/*
	eduVPN - VPN for education and research

	Copyright: 2026 The Commons Conservancy
	SPDX-License-Identifier: GPL-3.0+
*/

#include <WinSock2.h>
#include <WS2tcpip.h>
#include <Windows.h>
#include <winioctl.h>
#include <winternl.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <fwpmu.h>
#include <TlHelp32.h>
#include <initguid.h>
#include <WinStd/Win.h>
#include <mutex>
#include "splittunnel.h"

#include "../eduSplitTunnel/include/ioctl.h"
#include "../eduSplitTunnel/include/state.h"
#include "../eduSplitTunnel/include/config.h"
#include "../eduSplitTunnel/include/process.h"
#include "../eduSplitTunnel/include/sublayer.h"

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "ws2_32.lib")

using namespace std;
using namespace winstd;

// As the driver's src/ipaddr.h, which also declares kernel-side helpers.
typedef struct tag_ST_IP_ADDRESSES
{
	IN_ADDR TunnelIpv4;
	IN_ADDR InternetIpv4;
	IN6_ADDR TunnelIpv6;
	IN6_ADDR InternetIpv6;
}
ST_IP_ADDRESSES;

// WFP sublayers the driver registers its filters in.
// {6C1B6F0E-3F0D-4B0E-9C3A-2E7D5A1B8F01}
DEFINE_GUID(EDU_ST_SUBLAYER_BASELINE, 0x6c1b6f0e, 0x3f0d, 0x4b0e, 0x9c, 0x3a, 0x2e, 0x7d, 0x5a, 0x1b, 0x8f, 0x01);
// {6C1B6F0E-3F0D-4B0E-9C3A-2E7D5A1B8F02}
DEFINE_GUID(EDU_ST_SUBLAYER_DNS, 0x6c1b6f0e, 0x3f0d, 0x4b0e, 0x9c, 0x3a, 0x2e, 0x7d, 0x5a, 0x1b, 0x8f, 0x02);

// Fixed by the signed driver binary; Mullvad VPN uses the same device.
static const wchar_t device_name[] = L"\\\\.\\MULLVADSPLITTUNNEL";

// Worse than any LAN default route, so only sockets the driver binds to the VPN use it.
static const ULONG vpn_route_metric = 9000;

namespace
{
	struct state_t
	{
		const void* owner = nullptr;
		HANDLE device = INVALID_HANDLE_VALUE;
		NET_LUID vpn_luid = {};
		bool has_vpn4 = false, has_vpn6 = false;
		IN_ADDR vpn4 = {};
		IN6_ADDR vpn6 = {};
		bool route4 = false, route6 = false;
		ST_IP_ADDRESSES registered = {};
		HANDLE notification = nullptr;
	};
}

static wstring driver_service, driver_path;
static std::mutex state_lock;
static state_t active;

//
// Driver I/O. The device is exclusive; it is held open only while split tunneling is active.
//

static DWORD ioctl(_In_ HANDLE device, _In_ LONG code, _In_reads_bytes_opt_(in_size) const void* in, _In_ DWORD in_size, _Out_writes_bytes_opt_(out_size) void* out = nullptr, _In_ DWORD out_size = 0)
{
	// The driver's IOCTL codes are signed ints (device type 0x8000).
	DWORD returned;
	return DeviceIoControl(device, (DWORD)code, const_cast<void*>(in), in_size, out, out_size, &returned, nullptr) ?
		ERROR_SUCCESS : GetLastError();
}

static void ioctl_or_throw(_In_ HANDLE device, _In_ LONG code, _In_reads_bytes_opt_(in_size) const void* in, _In_ DWORD in_size, _In_z_ const char* what)
{
	DWORD err = ioctl(device, code, in, in_size);
	if (err != ERROR_SUCCESS)
		throw win_runtime_error(err, what);
}

static SIZE_T driver_state(_In_ HANDLE device)
{
	SIZE_T state = ST_DRIVER_STATE_NONE;
	DWORD err = ioctl(device, IOCTL_ST_GET_STATE, nullptr, 0, &state, sizeof(state));
	if (err != ERROR_SUCCESS)
		throw win_runtime_error(err, "Failed to query split tunnel driver state");
	return state;
}

// Windows Installer cannot register kernel drivers, so the driver service is registered here, on
// demand, and removed again by shutdown().
static DWORD start_driver_service()
{
	if (GetFileAttributesW(driver_path.c_str()) == INVALID_FILE_ATTRIBUTES)
		throw win_runtime_error("The split tunnel driver is not installed (x64 only)");
	sc_handle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE));
	if (!scm)
		throw win_runtime_error("OpenSCManager failed");
	sc_handle service(CreateServiceW(scm, driver_service.c_str(), driver_service.c_str(),
		SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG,
		SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, driver_path.c_str(),
		nullptr, nullptr, nullptr, nullptr, nullptr));
	if (!service) {
		if (GetLastError() != ERROR_SERVICE_EXISTS)
			throw win_runtime_error("Failed to register the split tunnel driver");
		service = OpenServiceW(scm, driver_service.c_str(), SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG);
		if (!service)
			throw win_runtime_error("Failed to open the split tunnel driver service");
		// The client may have been reinstalled elsewhere.
		ChangeServiceConfigW(service, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, driver_path.c_str(),
			nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
	}
	if (!StartServiceW(service, 0, nullptr)) {
		DWORD err = GetLastError();
		// Not fatal by itself: another service may already have loaded the same driver binary (a
		// second eduVPN client, Mullvad VPN), which makes ours fail to create the device. Opening the
		// device decides; this error is only reported if that fails too.
		if (err != ERROR_SERVICE_ALREADY_RUNNING)
			return err;
	}
	return ERROR_SUCCESS;
}

static void ensure_sublayers()
{
	HANDLE engine;
	FWPM_SESSION0 session = {};
	DWORD err = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_DEFAULT, nullptr, &session, &engine);
	if (err != ERROR_SUCCESS)
		throw win_runtime_error(err, "FwpmEngineOpen0 failed");
	struct { const GUID* key; const wchar_t* name; } layers[] = {
		{ &EDU_ST_SUBLAYER_BASELINE, L"eduVPN per-app split tunneling (baseline)" },
		{ &EDU_ST_SUBLAYER_DNS, L"eduVPN per-app split tunneling (DNS)" },
	};
	for (auto& l : layers) {
		FWPM_SUBLAYER0 s = {};
		s.subLayerKey = *l.key;
		s.displayData.name = const_cast<wchar_t*>(l.name);
		s.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
		s.weight = 0xffff;
		err = FwpmSubLayerAdd0(engine, &s, nullptr);
		if (err != ERROR_SUCCESS && err != FWP_E_ALREADY_EXISTS) {
			FwpmEngineClose0(engine);
			throw win_runtime_error(err, "FwpmSubLayerAdd0 failed");
		}
	}
	FwpmEngineClose0(engine);
}

// Every running process with its parent and native image path, as the driver wants it.
static vector<unsigned char> snapshot_processes()
{
	struct proc { DWORD pid, ppid; wstring image; };
	vector<proc> procs;
	file snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)); // INVALID_HANDLE_VALUE on failure, like a file
	if (!snap)
		throw win_runtime_error("CreateToolhelp32Snapshot failed");
	PROCESSENTRY32W pe = { sizeof(pe) };
	for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
		proc p = { pe.th32ProcessID, pe.th32ParentProcessID };
		process h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID));
		if (!!h) {
			wchar_t path[1024];
			DWORD len = _countof(path);
			if (QueryFullProcessImageNameW(h, PROCESS_NAME_NATIVE, path, &len))
				p.image.assign(path, len);
		}
		procs.push_back(move(p));
	}

	size_t strings = 0;
	for (auto& p : procs)
		strings += p.image.size() * sizeof(wchar_t);
	size_t total = sizeof(ST_PROCESS_DISCOVERY_HEADER) + procs.size() * sizeof(ST_PROCESS_DISCOVERY_ENTRY) + strings;
	vector<unsigned char> buf(total);
	auto header = reinterpret_cast<ST_PROCESS_DISCOVERY_HEADER*>(buf.data());
	header->NumEntries = procs.size();
	header->TotalLength = total;
	auto entry = reinterpret_cast<ST_PROCESS_DISCOVERY_ENTRY*>(header + 1);
	auto string_buffer = reinterpret_cast<unsigned char*>(entry + procs.size());
	size_t offset = 0;
	for (auto& p : procs) {
		entry->ProcessId = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(p.pid));
		entry->ParentProcessId = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(p.ppid));
		entry->ImageNameOffset = offset;
		entry->ImageNameLength = static_cast<USHORT>(p.image.size() * sizeof(wchar_t));
		memcpy(string_buffer + offset, p.image.data(), entry->ImageNameLength);
		offset += entry->ImageNameLength;
		++entry;
	}
	return buf;
}

// C:\dir\app.exe -> \Device\HarddiskVolumeN\dir\app.exe
static wstring native_path(_In_ const wstring& path)
{
	if (path.size() < 3 || path[1] != L':' || (path[2] != L'\\' && path[2] != L'/'))
		throw invalid_argument("Application paths must be absolute paths on a drive");
	wchar_t drive[3] = { path[0], L':', 0 }, device[MAX_PATH];
	if (!QueryDosDeviceW(drive, device, _countof(device)))
		throw win_runtime_error("QueryDosDevice failed");
	return wstring(device) + path.substr(2);
}

static vector<unsigned char> configuration(_In_ const vector<wstring>& apps)
{
	vector<wstring> images;
	for (auto& a : apps)
		images.push_back(native_path(a));
	size_t strings = 0;
	for (auto& i : images)
		strings += i.size() * sizeof(wchar_t);
	size_t total = sizeof(ST_CONFIGURATION_HEADER) + images.size() * sizeof(ST_CONFIGURATION_ENTRY) + strings;
	vector<unsigned char> buf(total);
	auto header = reinterpret_cast<ST_CONFIGURATION_HEADER*>(buf.data());
	header->NumEntries = images.size();
	header->TotalLength = total;
	auto entry = reinterpret_cast<ST_CONFIGURATION_ENTRY*>(header + 1);
	auto string_buffer = reinterpret_cast<unsigned char*>(entry + images.size());
	size_t offset = 0;
	for (auto& i : images) {
		entry->ImageNameOffset = offset;
		entry->ImageNameLength = static_cast<USHORT>(i.size() * sizeof(wchar_t));
		memcpy(string_buffer + offset, i.data(), entry->ImageNameLength);
		offset += entry->ImageNameLength;
		++entry;
	}
	return buf;
}

//
// Adapters and routes
//

static bool find_vpn_adapter(_In_opt_ const IN_ADDR* vpn4, _In_opt_ const IN6_ADDR* vpn6, _Out_ NET_LUID& luid)
{
	PMIB_UNICASTIPADDRESS_TABLE table;
	DWORD err = GetUnicastIpAddressTable(AF_UNSPEC, &table);
	if (err != NO_ERROR)
		throw win_runtime_error(err, "GetUnicastIpAddressTable failed");
	bool found = false;
	for (ULONG i = 0; i < table->NumEntries && !found; ++i) {
		auto& row = table->Table[i];
		if ((vpn4 && row.Address.si_family == AF_INET && row.Address.Ipv4.sin_addr.s_addr == vpn4->s_addr) ||
			(vpn6 && row.Address.si_family == AF_INET6 && IN6_ADDR_EQUAL(&row.Address.Ipv6.sin6_addr, vpn6))) {
			luid = row.InterfaceLuid;
			found = true;
		}
	}
	FreeMibTable(table);
	return found;
}

// The source address the system would use towards the internet, unless that is the VPN itself.
static bool lan_address(_In_ ADDRESS_FAMILY family, _In_ const NET_LUID& vpn_luid, _Out_ SOCKADDR_INET& address)
{
	SOCKADDR_INET destination = {};
	destination.si_family = family;
	if (family == AF_INET)
		InetPtonW(AF_INET, L"1.1.1.1", &destination.Ipv4.sin_addr);
	else
		InetPtonW(AF_INET6, L"2606:4700:4700::1111", &destination.Ipv6.sin6_addr);
	MIB_IPFORWARD_ROW2 route;
	if (GetBestRoute2(nullptr, 0, nullptr, &destination, 0, &route, &address) != NO_ERROR)
		return false;
	return route.InterfaceLuid.Value != vpn_luid.Value;
}

static ST_IP_ADDRESSES ip_addresses(_In_ const state_t& s)
{
	// The swap: driver "tunnel" = LAN (apps are kept off it), driver "internet" = VPN (apps are
	// bound to it).
	ST_IP_ADDRESSES ips = {};
	SOCKADDR_INET lan;
	if (s.has_vpn4) {
		ips.InternetIpv4 = s.vpn4;
		if (lan_address(AF_INET, s.vpn_luid, lan))
			ips.TunnelIpv4 = lan.Ipv4.sin_addr;
	}
	if (s.has_vpn6) {
		ips.InternetIpv6 = s.vpn6;
		if (lan_address(AF_INET6, s.vpn_luid, lan))
			ips.TunnelIpv6 = lan.Ipv6.sin6_addr;
	}
	return ips;
}

static bool add_default_route(_In_ const NET_LUID& luid, _In_ ADDRESS_FAMILY family)
{
	MIB_IPFORWARD_ROW2 row;
	InitializeIpForwardEntry(&row);
	row.InterfaceLuid = luid;
	row.DestinationPrefix.Prefix.si_family = family;
	row.NextHop.si_family = family;
	row.Metric = vpn_route_metric;
	row.Protocol = MIB_IPPROTO_NETMGMT;
	DWORD err = CreateIpForwardEntry2(&row);
	if (err == ERROR_OBJECT_ALREADY_EXISTS)
		return false;
	if (err != NO_ERROR)
		throw win_runtime_error(err, "Failed to add the VPN default route");
	return true;
}

static void delete_default_route(_In_ const NET_LUID& luid, _In_ ADDRESS_FAMILY family) noexcept
{
	MIB_IPFORWARD_ROW2 row;
	InitializeIpForwardEntry(&row);
	row.InterfaceLuid = luid;
	row.DestinationPrefix.Prefix.si_family = family;
	row.NextHop.si_family = family;
	DeleteIpForwardEntry2(&row);
}

// Re-registers the LAN addresses when they change (DHCP renewal, another Wi-Fi network...).
static VOID NETIOAPI_API_ on_address_change(_In_ PVOID, _In_opt_ PMIB_UNICASTIPADDRESS_ROW, _In_ MIB_NOTIFICATION_TYPE)
{
	std::lock_guard<std::mutex> guard(state_lock);
	if (!active.notification || active.device == INVALID_HANDLE_VALUE)
		return;
	try {
		auto ips = ip_addresses(active);
		if (memcmp(&ips, &active.registered, sizeof(ips)) != 0 &&
			ioctl(active.device, IOCTL_ST_REGISTER_IP_ADDRESSES, &ips, sizeof(ips)) == ERROR_SUCCESS)
			active.registered = ips;
	}
	catch (...) {}
}

//
// Teardown, with the lock held and the address notification already cancelled
//

static void teardown(_Inout_ state_t& s) noexcept
{
	if (s.device != INVALID_HANDLE_VALUE) {
		ioctl(s.device, IOCTL_ST_CLEAR_CONFIGURATION, nullptr, 0);
		ST_IP_ADDRESSES none = {};
		ioctl(s.device, IOCTL_ST_REGISTER_IP_ADDRESSES, &none, sizeof(none));
		CloseHandle(s.device);
	}
	if (s.route4)
		delete_default_route(s.vpn_luid, AF_INET);
	if (s.route6)
		delete_default_route(s.vpn_luid, AF_INET6);
	s = state_t();
}

void splittunnel::init(_In_z_ const wchar_t* driver_service_name, _In_z_ const wchar_t* driver_file_path)
{
	driver_service = driver_service_name;
	driver_path = driver_file_path;
	// The driver keeps its configuration when its handle is closed, so a crashed previous instance
	// may have left applications bound to a VPN that is gone.
	HANDLE device = CreateFileW(device_name, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
	if (device != INVALID_HANDLE_VALUE) {
		state_t stale;
		stale.device = device;
		teardown(stale);
	}
}

void splittunnel::start(_In_ const void* owner, _In_opt_ const IN_ADDR* vpn4, _In_opt_ const IN6_ADDR* vpn6, _In_ const vector<wstring>& apps)
{
	if (!vpn4 && !vpn6)
		throw invalid_argument("No VPN address given");
	if (apps.empty())
		throw invalid_argument("No applications given");
	auto config = configuration(apps);

	// Replace whatever is active.
	HANDLE notification;
	{
		std::lock_guard<std::mutex> guard(state_lock);
		notification = active.notification;
		active.notification = nullptr;
	}
	if (notification)
		CancelMibChangeNotify2(notification);
	std::lock_guard<std::mutex> guard(state_lock);
	teardown(active);

	state_t s;
	try {
		s.owner = owner;
		if (vpn4) { s.has_vpn4 = true; s.vpn4 = *vpn4; }
		if (vpn6) { s.has_vpn6 = true; s.vpn6 = *vpn6; }

		// The address may only just have been assigned.
		bool found = false;
		for (int i = 0; i < 50 && !(found = find_vpn_adapter(vpn4, vpn6, s.vpn_luid)); ++i)
			Sleep(100);
		if (!found)
			throw runtime_error("VPN adapter not found");

		DWORD start_err = start_driver_service();
		ensure_sublayers();
		s.device = CreateFileW(device_name, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
		if (s.device == INVALID_HANDLE_VALUE) {
			DWORD err = GetLastError();
			if (err == ERROR_ACCESS_DENIED)
				throw win_runtime_error(err, "The split tunnel driver is in use by another VPN client");
			if (start_err != ERROR_SUCCESS)
				throw win_runtime_error(start_err, "Failed to load the split tunnel driver");
			throw win_runtime_error(err, "Failed to open the split tunnel driver");
		}

		// STARTED -> INITIALIZED -> READY
		if (driver_state(s.device) == ST_DRIVER_STATE_STARTED) {
			ST_SUBLAYER_GUIDS guids = { EDU_ST_SUBLAYER_BASELINE, EDU_ST_SUBLAYER_DNS };
			ioctl_or_throw(s.device, IOCTL_ST_INITIALIZE, &guids, sizeof(guids), "Failed to initialize the split tunnel driver");
		}
		if (driver_state(s.device) == ST_DRIVER_STATE_INITIALIZED) {
			auto procs = snapshot_processes();
			ioctl_or_throw(s.device, IOCTL_ST_REGISTER_PROCESSES, procs.data(), (DWORD)procs.size(), "Failed to register processes with the split tunnel driver");
		}
		auto state = driver_state(s.device);
		if (state != ST_DRIVER_STATE_READY && state != ST_DRIVER_STATE_ENGAGED)
			throw runtime_error("The split tunnel driver is in an unusable state; restart Windows");

		// Only use the VPN for an address family the regular connection reaches the internet with.
		// Otherwise the VPN's default route would be the only one for that family, and would take
		// every application's traffic of that family, not just the configured ones'.
		SOCKADDR_INET probe;
		if (s.has_vpn4 && !lan_address(AF_INET, s.vpn_luid, probe))
			s.has_vpn4 = false;
		if (s.has_vpn6 && !lan_address(AF_INET6, s.vpn_luid, probe))
			s.has_vpn6 = false;
		if (!s.has_vpn4 && !s.has_vpn6)
			throw runtime_error("There is no internet connection outside the VPN");

		// Routes first, so bound sockets have somewhere to go the moment the driver engages.
		if (s.has_vpn4)
			s.route4 = add_default_route(s.vpn_luid, AF_INET);
		if (s.has_vpn6)
			s.route6 = add_default_route(s.vpn_luid, AF_INET6);

		s.registered = ip_addresses(s);
		ioctl_or_throw(s.device, IOCTL_ST_REGISTER_IP_ADDRESSES, &s.registered, sizeof(s.registered), "Failed to register addresses with the split tunnel driver");
		ioctl_or_throw(s.device, IOCTL_ST_SET_CONFIGURATION, config.data(), (DWORD)config.size(), "Failed to configure the split tunnel driver");
	}
	catch (...) {
		teardown(s);
		throw;
	}
	active = s;

	// The callback takes the lock, which is held here: it simply runs once this returns.
	DWORD err = NotifyUnicastIpAddressChange(AF_UNSPEC, on_address_change, nullptr, FALSE, &active.notification);
	if (err != NO_ERROR)
		active.notification = nullptr; // Not fatal: the LAN addresses are just not kept up to date.
}

void splittunnel::stop(_In_ const void* owner) noexcept
{
	HANDLE notification;
	{
		std::lock_guard<std::mutex> guard(state_lock);
		if (active.owner != owner || !owner)
			return;
		notification = active.notification;
		active.notification = nullptr;
	}
	if (notification)
		CancelMibChangeNotify2(notification);
	std::lock_guard<std::mutex> guard(state_lock);
	if (active.owner == owner)
		teardown(active);
}

void splittunnel::shutdown() noexcept
{
	stop(active.owner);
	if (driver_service.empty())
		return;
	sc_handle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
	if (!scm)
		return;
	sc_handle service(OpenServiceW(scm, driver_service.c_str(), SERVICE_STOP | DELETE));
	if (!service)
		return;
	SERVICE_STATUS status;
	ControlService(service, SERVICE_CONTROL_STOP, &status);
	DeleteService(service);
}
