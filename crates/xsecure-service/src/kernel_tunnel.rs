// SPDX-License-Identifier: GPL-2.0-or-later

//! Kernel tunnel controller for Windows RAS IKEv2 (ADR 0001, ADR 0005).
//!
//! Handles the Windows Remote Access Service (`rasapi32.dll`) phonebook and connection
//! lifecycle management for IKEv2 tunnels.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use xsecure_core::profile::{IkeV2AuthMethod, Profile, Protocol};

use crate::routes::{IpCidr, RouteSession, add_ip_route};
use crate::log_info;

/// Status of an active or stopped kernel tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelTunnelState {
    Disconnected,
    Connecting,
    Connected { ip: Option<String> },
    Failed(String),
}

#[allow(non_snake_case, dead_code)]
#[repr(C, packed(4))]
pub struct RASDIALPARAMSW {
    pub dwSize: u32,
    pub szEntryName: [u16; 257],
    pub szPhoneNumber: [u16; 129],
    pub szCallbackNumber: [u16; 129],
    pub szUserName: [u16; 257],
    pub szPassword: [u16; 257],
    pub szDomain: [u16; 16],
    pub dwSubEntry: u32,
    pub dwCallbackId: usize,
}

#[allow(non_snake_case, dead_code)]
#[repr(C, packed(4))]
pub struct RASCONNSTATUSW {
    pub dwSize: u32,
    pub rasconnstate: u32,
    pub dwError: u32,
    pub szDeviceType: [u16; 17],
    pub szDeviceName: [u16; 129],
    pub szPhoneNumber: [u16; 129],
}

#[allow(non_upper_case_globals, dead_code)]
pub const RASCS_Connected: u32 = 0x2000;
#[allow(non_upper_case_globals, dead_code)]
pub const RASCS_Disconnected: u32 = 0x2001;

#[cfg(windows)]
#[link(name = "rasapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RasDialW(
        lpRasDialExtensions: *const std::ffi::c_void,
        lpszPhonebook: *const u16,
        lpRasDialParams: *const RASDIALPARAMSW,
        dwNotifierType: u32,
        lpvNotifier: *const std::ffi::c_void,
        lphRasConn: *mut usize,
    ) -> u32;

    fn RasHangUpW(hrasconn: usize) -> u32;

    fn RasDeleteEntryW(
        lpszPhonebook: *const u16,
        lpszEntry: *const u16,
    ) -> u32;

    fn RasGetConnectStatusW(
        hrasconn: usize,
        lprasconnstatus: *mut RASCONNSTATUSW,
    ) -> u32;
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn copy_to_wide_buf(dest: &mut [u16], src: &str) {
    if dest.is_empty() {
        return;
    }
    let max = dest.len() - 1;
    let mut written = 0;
    for (d, s) in dest[..max].iter_mut().zip(src.encode_utf16()) {
        *d = s;
        written += 1;
    }
    dest[written] = 0;
}

/// Metric of the default route on the IKEv2 adapter: high enough that nothing picks it unless bound
/// to the adapter, as sing-box's `proxy` outbound is.
const LINK_METRIC: u32 = 9999;

/// The entry's name in Windows' VPN list; the tunnel adapter gets the same one.
const ENTRY_NAME: &str = "XSecure IKEv2";

/// Identifies our entry to Windows; constant so that each connect is the same VPN to it.
const ENTRY_GUID: &str = "7C0E3A5291B44F0A8D6E2B5FC1A94E20";

/// The all-users phonebook. Windows lists these entries, so a connected one shows in the taskbar.
/// The file also holds the user's own entries: change only ours, and never delete the file.
fn phonebook_path() -> Result<PathBuf, String> {
    let base = std::env::var_os("ProgramData").ok_or("ProgramData is not set")?;
    Ok(PathBuf::from(base).join(r"Microsoft\Network\Connections\Pbk\rasphone.pbk"))
}

/// `existing` with `entry` appended as a new section; every byte already there is kept.
fn append_entry(existing: &[u8], entry: &str) -> Vec<u8> {
    let mut out = existing.to_vec();
    if !out.is_empty() && !out.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(entry.replace('\n', "\r\n").as_bytes());
    out
}

/// Removes our entry, also one left behind by a service that did not shut down cleanly.
pub fn remove_entry() {
    #[cfg(windows)]
    if let Ok(path) = phonebook_path() {
        let pbk = to_wide_null(&path.to_string_lossy());
        let entry = to_wide_null(ENTRY_NAME);
        // SAFETY: both strings are NUL-terminated. A missing entry is not an error worth reporting.
        unsafe { RasDeleteEntryW(pbk.as_ptr(), entry.as_ptr()) };
    }
}

/// A Windows RAS IKEv2 connection used as a link under sing-box: it takes no traffic by itself, so
/// split rules (apps, sites, addresses) are decided by sing-box like for any other server.
pub struct IkeV2Session {
    entry_name: String,
    pbk_path: PathBuf,
    hrasconn: usize,
    route_session: Option<RouteSession>,
    has_v6: bool,
    #[allow(dead_code)]
    cancel: Arc<AtomicBool>,
}

impl IkeV2Session {
    /// Adds our entry to the phonebook and dials the IKEv2 connection.
    pub fn start(
        profile: &Profile,
        cancel: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        // `remote_id` and `ca_cert_pem` have no RAS equivalent: Windows checks the server certificate
        // against the server address and its own trust store.
        let (username, password, auth_method) = match &profile.protocol {
            Protocol::IkeV2 { username, password, auth_method, .. } => {
                (username.clone(), password.clone(), *auth_method)
            }
            _ => return Err("expected IKEv2 profile".into()),
        };

        // 500 and 4500 are the ports IKEv2 itself uses; RAS offers no way to dial any other.
        if !matches!(profile.port, 500 | 4500) {
            return Err("Windows IKEv2 cannot use a custom server port".into());
        }

        let entry_name = ENTRY_NAME.to_string();
        let pbk_path = phonebook_path()?;

        // Our section of the phonebook
        let pbk_content = generate_ikev2_pbk(
            &entry_name,
            &profile.server,
            auth_method,
        )?;
        remove_entry();
        let existing = match fs::read(&pbk_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("failed to read the Windows phonebook: {e}")),
        };
        if let Some(dir) = pbk_path.parent() {
            fs::create_dir_all(dir).map_err(|e| format!("failed to create the phonebook folder: {e}"))?;
        }
        fs::write(&pbk_path, append_entry(&existing, &pbk_content))
            .map_err(|e| format!("failed to add the IKEv2 entry to the Windows phonebook: {e}"))?;

        let mut dial_params: RASDIALPARAMSW = unsafe { std::mem::zeroed() };
        dial_params.dwSize = std::mem::size_of::<RASDIALPARAMSW>() as u32;
        let mut entry_buf = [0u16; 257];
        let mut phone_buf = [0u16; 129];
        let mut user_buf = [0u16; 257];
        let mut pass_buf = [0u16; 257];
        copy_to_wide_buf(&mut entry_buf, &entry_name);
        copy_to_wide_buf(&mut phone_buf, &profile.server);
        if let Some(ref u) = username {
            copy_to_wide_buf(&mut user_buf, u);
        }
        if let Some(ref p) = password {
            copy_to_wide_buf(&mut pass_buf, p);
        }
        dial_params.szEntryName = entry_buf;
        dial_params.szPhoneNumber = phone_buf;
        dial_params.szUserName = user_buf;
        dial_params.szPassword = pass_buf;

        let pbk_wide = to_wide_null(&pbk_path.to_string_lossy());
        let mut hrasconn: usize = 0;

        #[cfg(windows)]
        let ret = unsafe {
            RasDialW(
                std::ptr::null(),
                pbk_wide.as_ptr(),
                &dial_params,
                0,
                std::ptr::null(),
                &mut hrasconn,
            )
        };
        #[cfg(not(windows))]
        let ret = 0u32;

        if ret != 0 {
            #[cfg(windows)]
            if hrasconn != 0 {
                unsafe { RasHangUpW(hrasconn) };
            }
            remove_entry();
            return Err(format!("IKEv2 connection failed: {} (Windows error {ret})", ras_error_hint(ret)));
        }

        let mut session = Self {
            entry_name,
            pbk_path,
            hrasconn,
            route_session: None,
            has_v6: false,
            cancel,
        };

        let luid = session.find_ikev2_luid().ok_or("IKEv2: the tunnel adapter was not found")?;
        let if_index = crate::netif::if_index_from_luid(luid).ok_or("IKEv2: the tunnel adapter has no index")?;
        session.has_v6 = crate::netif::adapter_dns_and_ipv6(luid).1;
        let mut routes = RouteSession::new();
        routes.record(add_ip_route(&IpCidr::parse("0.0.0.0/0")?, if_index, None, LINK_METRIC)?);
        if session.has_v6 {
            routes.record(add_ip_route(&IpCidr::parse("::/0")?, if_index, None, LINK_METRIC)?);
        }
        session.route_session = Some(routes);
        crate::diagnostics::watch_kernel_tunnel(luid);

        Ok(session)
    }

    /// Queries the active connection status via `RasGetConnectStatusW`.
    pub fn query_status(&self) -> Result<KernelTunnelState, String> {
        #[cfg(windows)]
        unsafe {
            if self.hrasconn == 0 {
                return Ok(KernelTunnelState::Disconnected);
            }
            let mut status: RASCONNSTATUSW = std::mem::zeroed();
            status.dwSize = std::mem::size_of::<RASCONNSTATUSW>() as u32;
            let ret = RasGetConnectStatusW(self.hrasconn, &mut status);
            if ret != 0 {
                return Err(format!("RasGetConnectStatusW error {ret}"));
            }
            if status.rasconnstate == RASCS_Connected {
                Ok(KernelTunnelState::Connected { ip: None })
            } else if status.rasconnstate == RASCS_Disconnected {
                Ok(KernelTunnelState::Disconnected)
            } else {
                Ok(KernelTunnelState::Connecting)
            }
        }
        #[cfg(not(windows))]
        Ok(KernelTunnelState::Connected { ip: None })
    }

    /// Windows names the tunnel adapter after the phonebook entry.
    pub fn adapter_name(&self) -> &str {
        &self.entry_name
    }

    pub fn has_ipv6(&self) -> bool {
        self.has_v6
    }

    fn find_ikev2_luid(&self) -> Option<u64> {
        crate::netif::luid_by_alias(&self.entry_name)
    }

    pub fn stop(&mut self) {
        log_info!("stopping IKEv2 kernel tunnel {}", self.entry_name);
        if let Some(mut routes) = self.route_session.take() {
            routes.rollback();
        }

        #[cfg(windows)]
        unsafe {
            if self.hrasconn != 0 {
                let _ = RasHangUpW(self.hrasconn);
                self.hrasconn = 0;
            }
            let pbk_wide = to_wide_null(&self.pbk_path.to_string_lossy());
            let entry_wide = to_wide_null(&self.entry_name);
            let _ = RasDeleteEntryW(pbk_wide.as_ptr(), entry_wide.as_ptr());
        }

    }
}

impl Drop for IkeV2Session {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The RAS errors a user can act on.
fn ras_error_hint(code: u32) -> &'static str {
    match code {
        691 => "wrong username or password",
        809 => "no answer from the server (check the address, and that UDP 500/4500 is not blocked)",
        13801 => "the server certificate is not trusted by Windows, or does not match the server address",
        _ => "Windows could not dial",
    }
}

fn ensure_single_line_pbk(s: &str, field: &str) -> Result<(), String> {
    if s.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err(format!("invalid control characters in IKEv2 {field}"));
    }
    Ok(())
}

/// EAP configuration blob that Windows writes for EAP-MSCHAPv2 (EAP type 26), taken from an
/// entry created with `Add-VpnConnection -EapConfigXmlStream (New-EapConfiguration)`.
const EAP_MSCHAPV2_DATA: &str = "314442431A00000008000000010000000000000000000000";

/// The whole entry as Windows writes one. Dialling needs only a few of these keys, but Settings'
/// VPN page leaves out an entry that lacks the rest.
pub fn generate_ikev2_pbk(entry_name: &str, server: &str, auth_method: IkeV2AuthMethod) -> Result<String, String> {
    ensure_single_line_pbk(entry_name, "entry name")?;
    ensure_single_line_pbk(server, "server")?;
    if auth_method != IkeV2AuthMethod::EapMschapv2 {
        return Err(format!("IKEv2 auth method '{auth_method}' is not supported; use EAP-MSCHAPv2"));
    }
    // `PhoneNumber` belongs to the `DEVICE=vpn` section.
    Ok(format!(
        r"[{entry_name}]
Encoding=1
PBVersion=8
Type=2
AutoLogon=0
UseRasCredentials=1
LowDateTime=860025856
HighDateTime=31298264
DialParamsUID=18577296
Guid={ENTRY_GUID}
VpnStrategy=7
ExcludedProtocols=0
LcpExtensions=1
DataEncryption=256
SwCompression=0
NegotiateMultilinkAlways=0
SkipDoubleDialDialog=0
DialMode=0
OverridePref=15
RedialAttempts=3
RedialSeconds=60
IdleDisconnectSeconds=0
RedialOnLinkFailure=1
CallbackMode=0
CustomDialDll=
CustomDialFunc=
CustomRasDialDll=
ForceSecureCompartment=0
DisableIKENameEkuCheck=0
AuthenticateServer=0
ShareMsFilePrint=0
BindMsNetClient=1
SharedPhoneNumbers=0
GlobalDeviceSettings=0
PrerequisiteEntry=
PrerequisitePbk=
PreferredPort=VPN2-0
PreferredDevice=WAN Miniport (IKEv2)
PreferredBps=0
PreferredHwFlow=0
PreferredProtocol=0
PreferredCompression=0
PreferredSpeaker=0
PreferredMdmProtocol=0
PreviewUserPw=1
PreviewDomain=0
PreviewPhoneNumber=0
ShowDialingProgress=0
ShowMonitorIconInTaskBar=1
CustomAuthKey=26
CustomAuthData={EAP_MSCHAPV2_DATA}
AuthRestrictions=128
IpPrioritizeRemote=0
IpInterfaceMetric=0
IpHeaderCompression=0
IpAddress=0.0.0.0
IpDnsAddress=0.0.0.0
IpDns2Address=0.0.0.0
IpWinsAddress=0.0.0.0
IpWins2Address=0.0.0.0
IpAssign=1
IpNameAssign=1
IpDnsFlags=0
IpNBTFlags=1
TcpWindowSize=0
UseFlags=2
IpSecFlags=0
IpDnsSuffix=
Ipv6Assign=1
Ipv6Address=::
Ipv6PrefixLength=0
Ipv6PrioritizeRemote=0
Ipv6InterfaceMetric=0
Ipv6NameAssign=1
Ipv6DnsAddress=::
Ipv6Dns2Address=::
Ipv6Prefix=0000000000000000
Ipv6InterfaceId=0000000000000000
DisableClassBasedDefaultRoute=0
DisableMobility=0
NetworkOutageTime=1800
IDI=
IDR=
ImsConfig=0
IdiType=0
IdrType=0
ProvisionType=0
PreSharedKey=
CacheCredentials=0
NumCustomPolicy=0
NumEku=0
UseMachineRootCert=0
Disable_IKEv2_Fragmentation=0
PlumbIKEv2TSAsRoutes=0
NumServers=0
RouteVersion=1
NumRoutes=0
NumNrptRules=0
AutoTiggerCapable=0
NumAppIds=0
NumClassicAppIds=0
SecurityDescriptor=
ApnInfoProviderId=
ApnInfoUsername=
ApnInfoPassword=
ApnInfoAccessPoint=
ApnInfoAuthentication=1
ApnInfoCompression=0
DeviceComplianceEnabled=0
DeviceComplianceSsoEnabled=0
DeviceComplianceSsoEku=
DeviceComplianceSsoIssuer=
FlagsSet=0
Options=0
DisableDefaultDnsSuffixes=0
NumTrustedNetworks=0
NumDnsSearchSuffixes=0
PowershellCreatedProfile=0
ProxyFlags=0
ProxySettingsModified=0
ProvisioningAuthority=
AuthTypeOTP=0
GREKeyDefined=0
NumPerAppTrafficFilters=0
AlwaysOnCapable=0
DeviceTunnel=0
PrivateNetwork=0
ManagementApp=

NETCOMPONENTS=
ms_msclient=1
ms_server=0

MEDIA=rastapi
Port=VPN2-0
Device=WAN Miniport (IKEv2)

DEVICE=vpn
PhoneNumber={server}
AreaCode=
CountryCode=0
CountryID=0
UseDialingRules=0
Comment=
FriendlyName=
LastSelectedPhone=0
PromoteAlternates=0
TryNextAlternateOnFail=1
"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adding_our_entry_keeps_the_users_entries() {
        let users = b"[Work VPN]\r\nType=2\r\nPhoneNumber=\xff";
        let out = append_entry(users, "[XSecure IKEv2]\nType=2\n");
        assert!(out.starts_with(users));
        assert!(out.ends_with(b"\xff\r\n[XSecure IKEv2]\r\nType=2\r\n"));
        assert_eq!(append_entry(b"", "[a]\n"), b"[a]\r\n");
    }

    #[test]
    fn ikev2_pbk_requires_eap_mschapv2() {
        let pbk = generate_ikev2_pbk("TestEntry", "vpn.example.com", IkeV2AuthMethod::EapMschapv2).unwrap();
        assert!(pbk.starts_with("[TestEntry]\n"));
        assert!(pbk.contains("\nDEVICE=vpn\nPhoneNumber=vpn.example.com\n"));
        for line in ["VpnStrategy=7", "AuthRestrictions=128", "CustomAuthKey=26", "IpPrioritizeRemote=0"] {
            assert!(pbk.lines().any(|l| l == line), "missing {line}");
        }
        assert!(pbk.lines().any(|l| l.strip_prefix("Guid=").is_some_and(|g| g.len() == 32)));
        for unsupported in [IkeV2AuthMethod::Mschapv2, IkeV2AuthMethod::Psk, IkeV2AuthMethod::Certificate] {
            assert!(generate_ikev2_pbk("e", "vpn.example.com", unsupported).is_err());
        }
    }

    #[test]
    fn ikev2_pbk_rejects_ini_newline_injection() {
        let auth = IkeV2AuthMethod::EapMschapv2;
        assert!(generate_ikev2_pbk("ok", "vpn.example.com\nCustom=1", auth).is_err());
        assert!(generate_ikev2_pbk("ok\r\n[Evil]", "vpn.example.com", auth).is_err());
    }

    /// Dials a documentation address with the real RAS stack. A network error (not a phonebook or
    /// structure error) shows Windows accepted the entry. Slow and Windows-only, so run by hand.
    #[test]
    #[ignore]
    fn ikev2_dial_probe() {
        let profile = xsecure_core::parse_link("ikev2://u:p@203.0.113.1#probe").unwrap();
        let result = IkeV2Session::start(&profile, Arc::new(AtomicBool::new(false)));
        println!("dial result: {:?}", result.err());
    }

    #[test]
    fn ras_structs_match_windows_pack4_sizes() {
        assert_eq!(std::mem::size_of::<RASCONNSTATUSW>(), 564);
        let expected_dial = if cfg!(target_pointer_width = "64") { 2108 } else { 2104 };
        assert_eq!(std::mem::size_of::<RASDIALPARAMSW>(), expected_dial);
    }
}
