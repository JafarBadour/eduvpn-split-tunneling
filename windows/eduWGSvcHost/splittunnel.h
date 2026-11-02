/*
	eduVPN - VPN for education and research

	Copyright: 2026 The Commons Conservancy
	SPDX-License-Identifier: GPL-3.0+
*/

#pragma once

#include <Windows.h>
#include <inaddr.h>
#include <in6addr.h>
#include <string>
#include <vector>

//
// Per-application split tunneling ("only these apps use the VPN")
//
// Drives Mullvad's split tunnel driver (eduSplitTunnel/) with the tunnel and LAN roles swapped, so
// the driver binds the listed applications to the VPN adapter instead of keeping them off it. The
// VPN adapter gets a default route with a metric worse than the LAN's, so all other traffic keeps
// leaving outside the tunnel. See eduSplitTunnel/README.md.
//
// There is one driver per system, so there is one active configuration: whichever client started
// it last owns it, and only the owner's stop() takes it down.
//
namespace splittunnel
{
	///
	/// Sets the kernel service name and file of the driver, and clears any configuration a previous
	/// instance of this service left behind.
	///
	void init(_In_z_ const wchar_t* driver_service_name, _In_z_ const wchar_t* driver_file_path);

	///
	/// Routes the given applications through the VPN adapter holding the given address(es), and
	/// everything else outside of it. Replaces any active configuration.
	///
	/// \param[in] owner  Identifies the caller for stop()
	/// \param[in] vpn4   VPN adapter IPv4 address, or nullptr
	/// \param[in] vpn6   VPN adapter IPv6 address, or nullptr
	/// \param[in] apps   Win32 paths of the applications' executables
	///
	void start(_In_ const void* owner, _In_opt_ const IN_ADDR* vpn4, _In_opt_ const IN6_ADDR* vpn6, _In_ const std::vector<std::wstring>& apps);

	///
	/// Stops per-application split tunneling, if \p owner started it.
	///
	void stop(_In_ const void* owner) noexcept;

	///
	/// Stops per-application split tunneling and unregisters the driver service, so that
	/// uninstalling the client leaves nothing behind.
	///
	void shutdown() noexcept;
}
