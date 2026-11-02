/*
    eduVPN - VPN for education and research

    Copyright: 2026 The Commons Conservancy
    SPDX-License-Identifier: GPL-3.0+
*/

//
// eduSTCtl - manual test tool for per-app split tunneling
//
// The driver is Mullvad's split tunnel driver (../driver: their Microsoft-signed v1.3.0.0 build,
// unmodified, so it loads with Secure Boot on), which *excludes* apps from a tunnel. This tool runs
// it the other way round to *include* apps: it registers the VPN adapter's addresses as the
// driver's "internet" addresses and the LAN adapter's as its "tunnel" addresses, so the apps it is
// given get their sockets bound to the VPN adapter and are kept off the LAN adapter. Everything
// else keeps following the routing table, where the VPN only gets a low-priority default route.
//
// Usage (elevated):
//   eduSTCtl install <path\to\mullvad-split-tunnel.sys>
//   eduSTCtl uninstall
//   eduSTCtl list
//   eduSTCtl run [--vpn <ifIndex>] [--lan <ifIndex>] <app.exe> [<app.exe> ...]
//

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <winternl.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <fwpmu.h>
#include <tlhelp32.h>
#include <initguid.h>
#include <cstdio>
#include <cwchar>
#include <string>
#include <vector>

#include "../include/ioctl.h"
#include "../include/state.h"
#include "../include/config.h"
#include "../include/process.h"
#include "../include/sublayer.h"
#include "../include/events.h"

// ST_IP_ADDRESSES, as in the driver's src/ipaddr.h (which also declares kernel-side helpers).
typedef struct tag_ST_IP_ADDRESSES
{
	IN_ADDR TunnelIpv4;
	IN_ADDR InternetIpv4;
	IN6_ADDR TunnelIpv6;
	IN6_ADDR InternetIpv6;
}
ST_IP_ADDRESSES;

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")

static const wchar_t ServiceName[] = L"eduvpn-split-tunnel";
// Fixed by the signed driver binary. Mullvad VPN uses the same device, so only one of the two can
// drive it at a time.
static const wchar_t DeviceName[] = L"\\\\.\\MULLVADSPLITTUNNEL";
static const ULONG RouteMetric = 9000;

// WFP sublayers the driver registers its filters in.
// {6C1B6F0E-3F0D-4B0E-9C3A-2E7D5A1B8F01}
DEFINE_GUID(EDU_ST_SUBLAYER_BASELINE, 0x6c1b6f0e, 0x3f0d, 0x4b0e, 0x9c, 0x3a, 0x2e, 0x7d, 0x5a, 0x1b, 0x8f, 0x01);
// {6C1B6F0E-3F0D-4B0E-9C3A-2E7D5A1B8F02}
DEFINE_GUID(EDU_ST_SUBLAYER_DNS, 0x6c1b6f0e, 0x3f0d, 0x4b0e, 0x9c, 0x3a, 0x2e, 0x7d, 0x5a, 0x1b, 0x8f, 0x02);

static HANDLE g_stop;

static void fail(const wchar_t *what, DWORD error)
{
	fwprintf(stderr, L"%s failed: %lu (0x%08lx)\n", what, error, error);
	exit(1);
}

static BOOL WINAPI on_ctrl(DWORD)
{
	SetEvent(g_stop);
	return TRUE;
}

//
// Driver service
//

static int install(const wchar_t *sys_path)
{
	wchar_t full[MAX_PATH];
	if (!GetFullPathNameW(sys_path, _countof(full), full, nullptr))
		fail(L"GetFullPathName", GetLastError());
	SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
	if (!scm)
		fail(L"OpenSCManager", GetLastError());
	SC_HANDLE svc = CreateServiceW(scm, ServiceName, L"eduVPN DEBUG Split Tunnel Driver", SERVICE_ALL_ACCESS,
		SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, full,
		nullptr, nullptr, nullptr, nullptr, nullptr);
	if (!svc) {
		if (GetLastError() != ERROR_SERVICE_EXISTS)
			fail(L"CreateService", GetLastError());
		svc = OpenServiceW(scm, ServiceName, SERVICE_ALL_ACCESS);
		if (!svc)
			fail(L"OpenService", GetLastError());
		if (!ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, full,
				nullptr, nullptr, nullptr, nullptr, nullptr, nullptr))
			fail(L"ChangeServiceConfig", GetLastError());
	}
	if (!StartServiceW(svc, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
		fail(L"StartService", GetLastError());
	wprintf(L"Driver service \"%s\" is running (%s).\n", ServiceName, full);
	CloseServiceHandle(svc);
	CloseServiceHandle(scm);
	return 0;
}

static int uninstall()
{
	SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
	if (!scm)
		fail(L"OpenSCManager", GetLastError());
	SC_HANDLE svc = OpenServiceW(scm, ServiceName, SERVICE_ALL_ACCESS);
	if (!svc) {
		wprintf(L"Driver service is not installed.\n");
		return 0;
	}
	SERVICE_STATUS status;
	ControlService(svc, SERVICE_CONTROL_STOP, &status);
	if (!DeleteService(svc))
		fail(L"DeleteService", GetLastError());
	wprintf(L"Driver service removed.\n");
	CloseServiceHandle(svc);
	CloseServiceHandle(scm);
	return 0;
}

//
// Network adapters
//

struct adapter
{
	NET_IFINDEX index = 0;
	std::wstring name, description;
	bool up = false;
	IN_ADDR ipv4 = {};
	IN6_ADDR ipv6 = {};
	bool has_ipv4 = false, has_ipv6 = false;
};

static std::vector<adapter> adapters()
{
	ULONG size = 32 * 1024;
	std::vector<unsigned char> buf;
	ULONG r;
	do {
		buf.resize(size);
		r = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
			nullptr, (IP_ADAPTER_ADDRESSES *)buf.data(), &size);
	} while (r == ERROR_BUFFER_OVERFLOW);
	if (r != NO_ERROR)
		fail(L"GetAdaptersAddresses", r);
	std::vector<adapter> list;
	for (auto a = (IP_ADAPTER_ADDRESSES *)buf.data(); a; a = a->Next) {
		if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
			continue;
		adapter x;
		x.index = a->IfIndex ? a->IfIndex : a->Ipv6IfIndex;
		x.name = a->FriendlyName;
		x.description = a->Description;
		x.up = a->OperStatus == IfOperStatusUp;
		for (auto u = a->FirstUnicastAddress; u; u = u->Next) {
			auto sa = u->Address.lpSockaddr;
			if (sa->sa_family == AF_INET && !x.has_ipv4) {
				x.ipv4 = ((SOCKADDR_IN *)sa)->sin_addr;
				x.has_ipv4 = true;
			}
			else if (sa->sa_family == AF_INET6 && !x.has_ipv6) {
				auto &a6 = ((SOCKADDR_IN6 *)sa)->sin6_addr;
				// Global unicast only: link-local cannot carry redirected traffic.
				if ((a6.u.Byte[0] & 0xe0) == 0x20 && u->SuffixOrigin != IpSuffixOriginRandom) {
					x.ipv6 = a6;
					x.has_ipv6 = true;
				}
			}
		}
		list.push_back(x);
	}
	return list;
}

static bool looks_like_vpn(const adapter &a)
{
	std::wstring s = a.name + L" " + a.description;
	for (auto &c : s)
		c = towlower(c);
	for (auto needle : { L"wintun", L"tap-windows", L"openvpn", L"wireguard", L"eduvpn", L"data channel offload" })
		if (s.find(needle) != std::wstring::npos)
			return true;
	return false;
}

static std::wstring ip_string(const IN_ADDR &a)
{
	wchar_t s[INET_ADDRSTRLEN];
	InetNtopW(AF_INET, &a, s, _countof(s));
	return s;
}

static std::wstring ip_string(const IN6_ADDR &a)
{
	wchar_t s[INET6_ADDRSTRLEN];
	InetNtopW(AF_INET6, &a, s, _countof(s));
	return s;
}

static int list()
{
	for (auto &a : adapters()) {
		wprintf(L"%5lu  %-4s %-3s %-30s %s\n", a.index, a.up ? L"up" : L"down", looks_like_vpn(a) ? L"VPN" : L"",
			a.name.c_str(), a.description.c_str());
		if (a.has_ipv4)
			wprintf(L"         %s\n", ip_string(a.ipv4).c_str());
		if (a.has_ipv6)
			wprintf(L"         %s\n", ip_string(a.ipv6).c_str());
	}
	return 0;
}

//
// Driver I/O. The device is exclusive and opened for overlapped I/O, so an event read can be
// pending while other requests go through.
//

// The driver's IOCTL codes are signed ints (device type 0x8000).
static DWORD ioctl(HANDLE dev, LONG code, const void *in, DWORD in_size, void *out, DWORD out_size, DWORD *returned = nullptr)
{
	OVERLAPPED ov = {};
	ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	DWORD n = 0, error = ERROR_SUCCESS;
	if (!DeviceIoControl(dev, (DWORD)code, const_cast<void *>(in), in_size, out, out_size, nullptr, &ov) &&
		GetLastError() != ERROR_IO_PENDING)
		error = GetLastError();
	else if (!GetOverlappedResult(dev, &ov, &n, TRUE))
		error = GetLastError();
	CloseHandle(ov.hEvent);
	if (returned)
		*returned = n;
	return error;
}

static SIZE_T driver_state(HANDLE dev)
{
	SIZE_T state = 0;
	DWORD r = ioctl(dev, IOCTL_ST_GET_STATE, nullptr, 0, &state, sizeof(state));
	if (r != ERROR_SUCCESS)
		fail(L"IOCTL_ST_GET_STATE", r);
	return state;
}

static void ensure_sublayers()
{
	HANDLE engine;
	FWPM_SESSION0 session = {};
	DWORD r = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_DEFAULT, nullptr, &session, &engine);
	if (r != ERROR_SUCCESS)
		fail(L"FwpmEngineOpen", r);
	struct { const GUID *key; const wchar_t *name; } layers[] = {
		{ &EDU_ST_SUBLAYER_BASELINE, L"eduVPN DEBUG Split Tunnel (baseline)" },
		{ &EDU_ST_SUBLAYER_DNS, L"eduVPN DEBUG Split Tunnel (DNS)" },
	};
	for (auto &l : layers) {
		FWPM_SUBLAYER0 s = {};
		s.subLayerKey = *l.key;
		s.displayData.name = const_cast<wchar_t *>(l.name);
		s.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
		s.weight = 0xffff;
		r = FwpmSubLayerAdd0(engine, &s, nullptr);
		if (r != ERROR_SUCCESS && r != FWP_E_ALREADY_EXISTS)
			fail(L"FwpmSubLayerAdd", r);
	}
	FwpmEngineClose0(engine);
}

// Every running process with its parent and native image path, as the driver wants it.
static std::vector<unsigned char> process_snapshot()
{
	struct proc { DWORD pid, ppid; std::wstring image; };
	std::vector<proc> procs;
	HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (snap == INVALID_HANDLE_VALUE)
		fail(L"CreateToolhelp32Snapshot", GetLastError());
	PROCESSENTRY32W pe = { sizeof(pe) };
	for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
		proc p = { pe.th32ProcessID, pe.th32ParentProcessID };
		if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID)) {
			wchar_t path[1024];
			DWORD len = _countof(path);
			if (QueryFullProcessImageNameW(h, PROCESS_NAME_NATIVE, path, &len))
				p.image.assign(path, len);
			CloseHandle(h);
		}
		procs.push_back(p);
	}
	CloseHandle(snap);

	size_t strings = 0;
	for (auto &p : procs)
		strings += p.image.size() * sizeof(wchar_t);
	size_t total = sizeof(ST_PROCESS_DISCOVERY_HEADER) + procs.size() * sizeof(ST_PROCESS_DISCOVERY_ENTRY) + strings;
	std::vector<unsigned char> buf(total);
	auto header = (ST_PROCESS_DISCOVERY_HEADER *)buf.data();
	header->NumEntries = procs.size();
	header->TotalLength = total;
	auto entry = (ST_PROCESS_DISCOVERY_ENTRY *)(header + 1);
	auto string_buffer = (unsigned char *)(entry + procs.size());
	size_t offset = 0;
	for (auto &p : procs) {
		entry->ProcessId = (HANDLE)(ULONG_PTR)p.pid;
		entry->ParentProcessId = (HANDLE)(ULONG_PTR)p.ppid;
		entry->ImageNameOffset = offset;
		entry->ImageNameLength = (USHORT)(p.image.size() * sizeof(wchar_t));
		memcpy(string_buffer + offset, p.image.data(), entry->ImageNameLength);
		offset += entry->ImageNameLength;
		++entry;
	}
	return buf;
}

// C:\dir\app.exe -> \Device\HarddiskVolumeN\dir\app.exe
static std::wstring native_path(const wchar_t *path)
{
	wchar_t full[MAX_PATH];
	if (!GetFullPathNameW(path, _countof(full), full, nullptr))
		fail(L"GetFullPathName", GetLastError());
	if (GetFileAttributesW(full) == INVALID_FILE_ATTRIBUTES) {
		fwprintf(stderr, L"%s: not found\n", full);
		exit(1);
	}
	wchar_t drive[3] = { full[0], L':', 0 }, device[MAX_PATH];
	if (full[1] != L':' || !QueryDosDeviceW(drive, device, _countof(device))) {
		fwprintf(stderr, L"%s: only paths on a drive letter are supported\n", full);
		exit(1);
	}
	return std::wstring(device) + (full + 2);
}

static std::vector<unsigned char> configuration(const std::vector<std::wstring> &images)
{
	size_t strings = 0;
	for (auto &i : images)
		strings += i.size() * sizeof(wchar_t);
	size_t total = sizeof(ST_CONFIGURATION_HEADER) + images.size() * sizeof(ST_CONFIGURATION_ENTRY) + strings;
	std::vector<unsigned char> buf(total);
	auto header = (ST_CONFIGURATION_HEADER *)buf.data();
	header->NumEntries = images.size();
	header->TotalLength = total;
	auto entry = (ST_CONFIGURATION_ENTRY *)(header + 1);
	auto string_buffer = (unsigned char *)(entry + images.size());
	size_t offset = 0;
	for (auto &i : images) {
		entry->ImageNameOffset = offset;
		entry->ImageNameLength = (USHORT)(i.size() * sizeof(wchar_t));
		memcpy(string_buffer + offset, i.data(), entry->ImageNameLength);
		offset += entry->ImageNameLength;
		++entry;
	}
	return buf;
}

// Default route on the VPN adapter, worse than the LAN's, so only bound sockets use it.
static bool add_default_route(NET_IFINDEX vpn, ADDRESS_FAMILY family, MIB_IPFORWARD_ROW2 &row)
{
	InitializeIpForwardEntry(&row);
	row.InterfaceIndex = vpn;
	row.DestinationPrefix.Prefix.si_family = family;
	row.DestinationPrefix.PrefixLength = 0;
	row.NextHop.si_family = family;
	row.Metric = RouteMetric;
	row.Protocol = MIB_IPPROTO_NETMGMT;
	DWORD r = CreateIpForwardEntry2(&row);
	if (r == ERROR_OBJECT_ALREADY_EXISTS)
		return false;
	if (r != NO_ERROR)
		fail(L"CreateIpForwardEntry2", r);
	return true;
}

static void print_event(const unsigned char *buf, DWORD size)
{
	if (size < offsetof(ST_EVENT_HEADER, EventData))
		return;
	auto header = (const ST_EVENT_HEADER *)buf;
	switch (header->EventId) {
	case ST_EVENT_ID_START_SPLITTING_PROCESS:
	case ST_EVENT_ID_STOP_SPLITTING_PROCESS: {
		auto e = (const ST_SPLITTING_EVENT *)header->EventData;
		wprintf(L"%s pid %lu: %.*s\n",
			header->EventId == ST_EVENT_ID_START_SPLITTING_PROCESS ? L"VPN    " : L"no VPN ",
			(DWORD)(ULONG_PTR)e->ProcessId, (int)(e->ImageNameLength / sizeof(wchar_t)), e->ImageName);
		break;
	}
	case ST_EVENT_ID_ERROR_START_SPLITTING_PROCESS:
	case ST_EVENT_ID_ERROR_STOP_SPLITTING_PROCESS: {
		auto e = (const ST_SPLITTING_ERROR_EVENT *)header->EventData;
		wprintf(L"ERROR  pid %lu: could not %s %.*s\n", (DWORD)(ULONG_PTR)e->ProcessId,
			header->EventId == ST_EVENT_ID_ERROR_START_SPLITTING_PROCESS ? L"route" : L"release",
			(int)(e->ImageNameLength / sizeof(wchar_t)), e->ImageName);
		break;
	}
	default:
		wprintf(L"event 0x%08x (%Iu bytes)\n", (unsigned)header->EventId, header->EventSize);
	}
}

static int run(NET_IFINDEX vpn_index, NET_IFINDEX lan_index, const std::vector<std::wstring> &apps)
{
	// Pick adapters.
	auto all = adapters();
	const adapter *vpn = nullptr, *lan = nullptr;
	for (auto &a : all) {
		if (vpn_index ? a.index == vpn_index : (a.up && a.has_ipv4 && looks_like_vpn(a)))
			vpn = vpn ? vpn : &a;
	}
	if (!vpn) {
		fwprintf(stderr, L"No VPN adapter found. Connect eduVPN DEBUG first, or pass --vpn (see \"list\").\n");
		return 1;
	}
	if (!lan_index) {
		SOCKADDR_INET dest = {};
		dest.si_family = AF_INET;
		InetPtonW(AF_INET, L"1.1.1.1", &dest.Ipv4.sin_addr);
		DWORD best;
		if (GetBestInterfaceEx((SOCKADDR *)&dest, &best) == NO_ERROR && best != vpn->index)
			lan_index = best;
	}
	for (auto &a : all) {
		if (lan_index ? a.index == lan_index : (a.up && a.has_ipv4 && !looks_like_vpn(a) && a.index != vpn->index))
			lan = lan ? lan : &a;
	}
	if (!lan) {
		fwprintf(stderr, L"No LAN adapter found; pass --lan (see \"list\").\n");
		return 1;
	}
	wprintf(L"VPN adapter: %lu %s  %s %s\n", vpn->index, vpn->name.c_str(),
		vpn->has_ipv4 ? ip_string(vpn->ipv4).c_str() : L"", vpn->has_ipv6 ? ip_string(vpn->ipv6).c_str() : L"");
	wprintf(L"LAN adapter: %lu %s  %s %s\n", lan->index, lan->name.c_str(),
		lan->has_ipv4 ? ip_string(lan->ipv4).c_str() : L"", lan->has_ipv6 ? ip_string(lan->ipv6).c_str() : L"");

	std::vector<std::wstring> images;
	for (auto &a : apps)
		images.push_back(native_path(a.c_str()));

	// Driver bring-up: STARTED -> INITIALIZED -> READY.
	ensure_sublayers();
	HANDLE dev = CreateFileW(DeviceName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
	if (dev == INVALID_HANDLE_VALUE)
		fail(L"Opening the driver (is it installed and running? run \"install\")", GetLastError());
	DWORD r;
	if (driver_state(dev) == ST_DRIVER_STATE_STARTED) {
		ST_SUBLAYER_GUIDS guids = { EDU_ST_SUBLAYER_BASELINE, EDU_ST_SUBLAYER_DNS };
		if ((r = ioctl(dev, IOCTL_ST_INITIALIZE, &guids, sizeof(guids), nullptr, 0)) != ERROR_SUCCESS)
			fail(L"IOCTL_ST_INITIALIZE", r);
	}
	if (driver_state(dev) == ST_DRIVER_STATE_INITIALIZED) {
		auto procs = process_snapshot();
		if ((r = ioctl(dev, IOCTL_ST_REGISTER_PROCESSES, procs.data(), (DWORD)procs.size(), nullptr, 0)) != ERROR_SUCCESS)
			fail(L"IOCTL_ST_REGISTER_PROCESSES", r);
	}
	SIZE_T state = driver_state(dev);
	if (state != ST_DRIVER_STATE_READY && state != ST_DRIVER_STATE_ENGAGED) {
		fwprintf(stderr, L"Driver is in state %Iu, expected READY. Reinstall it (uninstall, install).\n", state);
		return 1;
	}

	// Routes first, so bound sockets have somewhere to go the moment the driver engages.
	MIB_IPFORWARD_ROW2 route4, route6;
	bool added4 = add_default_route(vpn->index, AF_INET, route4);
	bool added6 = vpn->has_ipv6 && add_default_route(vpn->index, AF_INET6, route6);

	// The swap: driver "tunnel" = LAN, driver "internet" = VPN.
	ST_IP_ADDRESSES ips = {};
	if (lan->has_ipv4) ips.TunnelIpv4 = lan->ipv4;
	if (vpn->has_ipv4) ips.InternetIpv4 = vpn->ipv4;
	if (lan->has_ipv6) ips.TunnelIpv6 = lan->ipv6;
	if (vpn->has_ipv6) ips.InternetIpv6 = vpn->ipv6;
	if ((r = ioctl(dev, IOCTL_ST_REGISTER_IP_ADDRESSES, &ips, sizeof(ips), nullptr, 0)) != ERROR_SUCCESS)
		fail(L"IOCTL_ST_REGISTER_IP_ADDRESSES", r);
	auto config = configuration(images);
	if ((r = ioctl(dev, IOCTL_ST_SET_CONFIGURATION, config.data(), (DWORD)config.size(), nullptr, 0)) != ERROR_SUCCESS)
		fail(L"IOCTL_ST_SET_CONFIGURATION", r);
	wprintf(L"Driver state: %s. Only these apps use the VPN now:\n",
		driver_state(dev) == ST_DRIVER_STATE_ENGAGED ? L"ENGAGED" : L"not engaged (!)");
	for (auto &a : apps)
		wprintf(L"  %s\n", a.c_str());
	wprintf(L"Press Ctrl+C to stop.\n\n");

	// Print driver events until Ctrl+C.
	g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	SetConsoleCtrlHandler(on_ctrl, TRUE);
	std::vector<unsigned char> event(16 * 1024);
	OVERLAPPED ov = {};
	ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	for (;;) {
		ResetEvent(ov.hEvent);
		if (!DeviceIoControl(dev, (DWORD)IOCTL_ST_DEQUEUE_EVENT, nullptr, 0, event.data(), (DWORD)event.size(), nullptr, &ov) &&
			GetLastError() != ERROR_IO_PENDING)
			fail(L"IOCTL_ST_DEQUEUE_EVENT", GetLastError());
		HANDLE waits[] = { ov.hEvent, g_stop };
		if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) != WAIT_OBJECT_0) {
			CancelIoEx(dev, &ov);
			DWORD n;
			GetOverlappedResult(dev, &ov, &n, TRUE);
			break;
		}
		DWORD n;
		if (GetOverlappedResult(dev, &ov, &n, FALSE))
			print_event(event.data(), n);
	}

	wprintf(L"\nStopping: all traffic follows the routing table again.\n");
	if ((r = ioctl(dev, IOCTL_ST_CLEAR_CONFIGURATION, nullptr, 0, nullptr, 0)) != ERROR_SUCCESS)
		fwprintf(stderr, L"IOCTL_ST_CLEAR_CONFIGURATION failed: %lu\n", r);
	ST_IP_ADDRESSES none = {};
	ioctl(dev, IOCTL_ST_REGISTER_IP_ADDRESSES, &none, sizeof(none), nullptr, 0);
	if (added4)
		DeleteIpForwardEntry2(&route4);
	if (added6)
		DeleteIpForwardEntry2(&route6);
	CloseHandle(dev);
	return 0;
}

int wmain(int argc, wchar_t **argv)
{
	if (argc >= 3 && !wcscmp(argv[1], L"install"))
		return install(argv[2]);
	if (argc == 2 && !wcscmp(argv[1], L"uninstall"))
		return uninstall();
	if (argc == 2 && !wcscmp(argv[1], L"list"))
		return list();
	if (argc >= 3 && !wcscmp(argv[1], L"run")) {
		NET_IFINDEX vpn = 0, lan = 0;
		std::vector<std::wstring> apps;
		for (int i = 2; i < argc; ++i) {
			if (!wcscmp(argv[i], L"--vpn") && i + 1 < argc)
				vpn = wcstoul(argv[++i], nullptr, 10);
			else if (!wcscmp(argv[i], L"--lan") && i + 1 < argc)
				lan = wcstoul(argv[++i], nullptr, 10);
			else
				apps.push_back(argv[i]);
		}
		if (!apps.empty())
			return run(vpn, lan, apps);
	}
	fwprintf(stderr,
		L"Usage (from an elevated prompt):\n"
		L"  eduSTCtl install <path\\to\\mullvad-split-tunnel.sys>\n"
		L"  eduSTCtl uninstall\n"
		L"  eduSTCtl list\n"
		L"  eduSTCtl run [--vpn <ifIndex>] [--lan <ifIndex>] <app.exe> [<app.exe> ...]\n");
	return 2;
}
