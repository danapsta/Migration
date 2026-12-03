# ITGlue Configuration field map

`Invoke-ServerBaseline.ps1` (menu 4) writes `itglue\itglue-configuration.json` and
`itglue\ITGLUE-CONFIGURATION.md`. They are entered into ITGlue **through the web UI** (by hand,
or with Claude in Chrome using the `itglue-fill` workflow below). The toolkit never calls the
ITGlue API and never collects passwords.

## Configuration fields

| ITGlue field | Source on the server | Notes |
|---|---|---|
| Name | `COMPUTERNAME` | Usually synced from the PSA/RMM: do not overwrite. |
| Configuration Type | `-ConfigurationType`, default *Managed Server* / *Managed Virtual Server* | Match your ITGlue type list. |
| Configuration Status | `-ConfigurationStatus`, default *Active* | |
| Hostname | FQDN | Synced. |
| Primary IP | First IPv4 of the adapter with a default gateway | Synced. |
| Default Gateway | Same adapter | |
| MAC Address | Same adapter | Synced. |
| Serial Number | `Win32_BIOS.SerialNumber` (physical only) | Synced. Blank for VMs. |
| Asset Tag | `Win32_SystemEnclosure.SMBIOSAssetTag` (placeholder values ignored) | |
| Manufacturer / Model | `Win32_ComputerSystem` | Synced. |
| Operating System | `Win32_OperatingSystem.Caption` | Synced. |
| Operating System Notes | Build.UBR, display version, edition, activation status and channel, last 5 of the key | |
| Location, Contact, Installed By, Purchased By, Warranty Expires | Parameters of the same name | Listed under Manual Fields when not given. |
| Installed At | OS install date | |

"Synced" is controlled by `-SyncedFields` (defaults: Name, Hostname, Serial Number, Manufacturer,
Model, Operating System, Primary IP, MAC Address). Synced fields are exported for comparison
only: if ITGlue disagrees, report the mismatch; the sync, not the technician, fixes it.

## Interfaces

One row per adapter with a MAC (name, IP, MAC, primary flag, and notes holding description, link
speed, VLAN and DNS servers). On physical servers the BMC (XCC / iDRAC / iLO) is added as an
interface when Windows can read it through IPMI (`Microsoft_IPMI`, Get LAN Configuration). If it
cannot, "BMC / out-of-band IP and MAC" is listed as a manual field.

## Notes body

Pasted as-is into the Notes field: roles, platform and serial, CPU / RAM, volumes, physical
disks, core licensing (sockets, cores, licences per stack), OS install date and BIOS, BMC address,
hosted VMs (generation, vCPU, memory, auto-start), agents found, and the checklist score.

## Related items

Suggested links: hosted VMs (on a Hyper-V host), the hypervisor host (inside a VM), the gateway
(firewall), DNS servers (domain controllers), and a placeholder for switch port / UPS.

## Passwords

Placeholders only, created as **separate Password entries linked to the configuration**:
local Administrator / break-glass, BMC admin (physical), DSRM (domain controllers). Never paste a
password into Notes.

## Checklist ("good looks like")

`CHECKLIST.md` scores each area Pass / Warn / Manual: OS and patches, pending reboot, activation,
core licensing, firmware, RAID / storage, power, warranty, BMC access, roles, Hyper-V paths, VMs,
virtual disks, checkpoints and switches, services, disks, backup and VSS, security agents, network,
firewall and RDP, time source, local admins, scheduled tasks, event logs, software, DC health.
Manual rows are the ones Windows cannot see (firmware, RAID, PSUs, warranty): check them in the
BMC or on site before the configuration is marked complete.

## itglue-fill workflow (Claude in Chrome)

1. Open the client's Configuration in ITGlue (or create it) in Chrome.
2. Give Claude `itglue-configuration.json`. Claude reads the current record first and shows a diff.
3. Claude fills only non-synced fields that are empty or different, adds interfaces and related
   items, pastes the Notes body, and lists the Password placeholders for you to create.
4. Claude asks for confirmation before saving, then re-reads the saved record to confirm.
