//! The PowerShell scripts in `tools` repeat keys, layers, offsets and
//! constants of this crate. `remove-filters.ps1` is the last resort when
//! the programs are gone, so a copy that has drifted apart must fail here,
//! not on a computer without a network.

use std::collections::BTreeSet;
use std::mem::{offset_of, size_of};

use stopinet_core::SERVICE_NAME;
use stopinet_win::plan::Layer;
use stopinet_win::wfp::{PROVIDER_KEY, SUBLAYER_KEY};
use windows_sys::Win32::Foundation::{FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform as fwp;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

const REMOVE_FILTERS: &str = include_str!("../../../tools/remove-filters.ps1");
const BLOCKED: &str = include_str!("../../../tools/blocked.ps1");
const SERVICE_MANIFEST: &str = include_str!("../../stopinet-service/Cargo.toml");

/// `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`, as the scripts write keys.
fn braced(guid: &GUID) -> String {
    let [a, b, rest @ ..] = guid.data4;
    let rest: String = rest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{{{:08x}-{:04x}-{:04x}-{a:02x}{b:02x}-{rest}}}",
        guid.data1, guid.data2, guid.data3
    )
}

/// The single line of `script` that starts with `start`, without the start.
fn after<'a>(script: &'a str, start: &str) -> &'a str {
    let mut found = script
        .lines()
        .filter_map(|line| line.trim().strip_prefix(start));
    let rest = found.next().unwrap_or_else(|| panic!("no line {start}"));
    assert!(found.next().is_none(), "more than one line {start}");
    rest
}

/// Value of a C# constant in `remove-filters.ps1`.
fn constant(kind: &str, name: &str) -> u32 {
    let value =
        after(REMOVE_FILTERS, &format!("private const {kind} {name} = ")).trim_end_matches(';');
    match value.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => value.parse(),
    }
    .unwrap_or_else(|error| panic!("{name} = {value}: {error}"))
}

/// `FWPM_LAYER_*` key of a layer. A new layer does not compile here until it
/// is added, and then the test fails until the script has it too.
fn layer_key(layer: Layer) -> GUID {
    match layer {
        Layer::ConnectV4 => fwp::FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::ConnectV6 => fwp::FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::RecvAcceptV4 => fwp::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::RecvAcceptV6 => fwp::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        Layer::ForwardV4 => fwp::FWPM_LAYER_IPFORWARD_V4,
        Layer::ForwardV6 => fwp::FWPM_LAYER_IPFORWARD_V6,
        Layer::OutboundPacketV4 => fwp::FWPM_LAYER_OUTBOUND_IPPACKET_V4,
        Layer::OutboundPacketV6 => fwp::FWPM_LAYER_OUTBOUND_IPPACKET_V6,
    }
}

#[test]
fn scripts_use_the_keys_of_stop_internet() {
    let provider = format!("'{}'", braced(&PROVIDER_KEY));
    let sublayer = format!("'{}'", braced(&SUBLAYER_KEY));
    assert_eq!(after(REMOVE_FILTERS, "$provider = "), provider);
    assert_eq!(after(REMOVE_FILTERS, "$sublayer = "), sublayer);
    assert_eq!(after(BLOCKED, "$provider = "), provider);
}

#[test]
fn removal_script_knows_the_service() {
    assert_eq!(
        after(REMOVE_FILTERS, "$service = "),
        format!("'{SERVICE_NAME}'")
    );
    // The program is named after its package.
    let program = after(REMOVE_FILTERS, "$program = ").trim_matches('\'');
    assert_eq!(after(SERVICE_MANIFEST, "name = "), format!("\"{program}\""));
}

#[test]
fn removal_script_looks_at_every_layer() {
    let ours: BTreeSet<String> = Layer::ALL
        .into_iter()
        .map(|layer| braced(&layer_key(layer)))
        .collect();
    let list = REMOVE_FILTERS
        .split_once("$layers = @(")
        .and_then(|(_, rest)| rest.split_once("\n)"))
        .expect("the script has a list of layers")
        .0;
    let in_script: BTreeSet<String> = list
        .lines()
        .filter_map(|line| line.trim().strip_prefix('\''))
        .filter_map(|line| line.split_once('\''))
        .map(|(key, _)| key.to_owned())
        .collect();
    assert_eq!(in_script, ours);
}

#[test]
fn removal_script_uses_the_constants_of_windows() {
    for (name, value) in [
        ("RPC_C_AUTHN_WINNT", RPC_C_AUTHN_WINNT),
        ("FWP_E_PROVIDER_NOT_FOUND", FWP_E_PROVIDER_NOT_FOUND as u32),
        ("FWP_E_SUBLAYER_NOT_FOUND", FWP_E_SUBLAYER_NOT_FOUND as u32),
        (
            "FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME",
            fwp::FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME,
        ),
        (
            "FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED",
            fwp::FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
        ),
        ("ALL_ACTIONS", u32::MAX),
        (
            "FWPM_FILTER_FLAG_PERSISTENT",
            fwp::FWPM_FILTER_FLAG_PERSISTENT,
        ),
        ("FWPM_FILTER_FLAG_BOOTTIME", fwp::FWPM_FILTER_FLAG_BOOTTIME),
        (
            "FWPM_PROVIDER_FLAG_PERSISTENT",
            fwp::FWPM_PROVIDER_FLAG_PERSISTENT,
        ),
        (
            "FWPM_SUBLAYER_FLAG_PERSISTENT",
            fwp::FWPM_SUBLAYER_FLAG_PERSISTENT,
        ),
    ] {
        assert_eq!(constant("uint", name), value, "{name}");
    }
    assert_eq!(
        constant("int", "FWP_FILTER_ENUM_OVERLAPPING"),
        fwp::FWP_FILTER_ENUM_OVERLAPPING as u32
    );
}

#[test]
fn removal_script_reads_the_structures_of_windows() {
    use fwp::{FWPM_FILTER_ENUM_TEMPLATE0 as Template, FWPM_FILTER0 as Filter};

    for (name, offset) in [
        ("FILTER_KEY", offset_of!(Filter, filterKey)),
        ("FILTER_FLAGS", offset_of!(Filter, flags)),
        ("FILTER_PROVIDER_KEY", offset_of!(Filter, providerKey)),
        ("PROVIDER_FLAGS", offset_of!(fwp::FWPM_PROVIDER0, flags)),
        ("SUBLAYER_FLAGS", offset_of!(fwp::FWPM_SUBLAYER0, flags)),
    ] {
        assert_eq!(constant("int", name) as usize, offset, "{name}");
    }

    let fields = [
        ("IntPtr ProviderKey", offset_of!(Template, providerKey)),
        ("Guid LayerKey", offset_of!(Template, layerKey)),
        ("int EnumType", offset_of!(Template, enumType)),
        ("uint Flags", offset_of!(Template, flags)),
        (
            "IntPtr ProviderContextTemplate",
            offset_of!(Template, providerContextTemplate),
        ),
        (
            "uint NumFilterConditions",
            offset_of!(Template, numFilterConditions),
        ),
        (
            "IntPtr FilterCondition",
            offset_of!(Template, filterCondition),
        ),
        ("uint ActionMask", offset_of!(Template, actionMask)),
        ("IntPtr CalloutKey", offset_of!(Template, calloutKey)),
    ];
    for (field, offset) in fields {
        let line = format!("[FieldOffset({offset})] public {field};");
        assert!(REMOVE_FILTERS.contains(&line), "{line}");
    }
    assert_eq!(
        REMOVE_FILTERS.matches("[FieldOffset(").count(),
        fields.len()
    );
    assert!(REMOVE_FILTERS.contains(&format!("Size = {})]", size_of::<Template>())));
}
