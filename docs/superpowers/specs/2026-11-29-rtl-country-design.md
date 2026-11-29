# RTL8852BU country setting

## Why

The RTL8852BU picks its TX power from Realtek's per-country tables. The driver reads the country from
`WIFI_CONF_DIR/country` and uses `US` when the file is missing. US was chosen because the ETSI table (VN and
most of the world) holds 5 GHz channels 112 to 128 to 7 dBm, too weak for the AP to hear.

On 2.4 GHz the dongle and its bus-powered hub drop off USB under load. The suspected cause is the US (FCC)
table driving the dongle harder than the hub can feed; no test has yet compared drop counts between tables
(the 2026-11-29 VN run was invalid, the country was written after the dongle had opened). At close range the ETSI 2.4 GHz table also gave more upload: median 105 against 79 Mbit/s over 10
restarts each. TP-Link rates the TX20U Nano at 10 dBm (FCC) on both bands.

The country can only be changed by editing a root-owned file today.

## Goals

- A default that uses the ETSI table on 2.4 GHz and the FCC table on 5 GHz, so no user has to touch a setting
  to avoid the 2.4 GHz drop or the weak 5 GHz channels.
- A menu setting to pick one country's tables instead.

## Non-goals

- A country list in the menu beyond a few entries. Any other two letters still go in the file by hand.
- The AIC8800D80. Its firmware has no per-country table here.
- Changing the vendored rtw89 sources under `third_party/rtw89`.

## Anti-goals

- Slower plug-in or connect. The setting must not add a scan, a firmware reload or a USB reset.
- Lower 5 GHz throughput than today's US default.

## Approaches

1. Menu with US, VN and others, default US. Smallest, but 2.4 GHz keeps dropping until a user finds the
   setting.
2. Default "Auto": ETSI on 2.4 GHz, FCC on 5 GHz, plus the menu for a single country. Picked by the user on
   2026-11-29.
3. Cap TX power to the 10 dBm spec. Rejected: it also cuts 5 GHz range.

## Design

- File values: `auto` (the default, also used when the file is missing or unreadable), or two letters.
- Auto: the driver hints `US` as today, then the shim swaps `rtwdev->regulatory.regd` for a static
  `struct rtw89_regd` with 2G = `RTW89_ETSI`, 5G = `RTW89_FCC`, 6G = `RTW89_FCC`, and reapplies TX power
  (`rtw89_core_set_chip_txpwr`) under the wiphy lock. This lives in a shim file next to
  `src/lkpi/rtw89_led.c`, which already reaches rtw89 internals.
- Daemon: a `COUNTRY <auto|XX>` command validates the value, writes the file with `write_pref`, and the status
  JSON reports `country` for RTL8852BU dongles only, like `mac_random`.
- Menu: a "Country" submenu in each RTL8852BU section with Auto, US and VN; a value from the file that is not in
  the list shows as a checked extra item. The file is shared by all RTL8852BU dongles, so the submenu says so in
  its tooltip.
- When it applies: at the dongle's next connect, like Preferred Band. The driver rereads the file before each
  connect and reapplies only when it changed.
- INSTALL settings table: `country` row updated for `auto`.

## Left to the builder

- Where exactly the reapply hooks in before a connect, as long as it adds no scan or reset.
- Whether `rtw89_regd_apply_policy_*` needs rerunning after the swap.
- Test: a unit check that Auto yields ETSI on 2G and FCC on 5G. Hardware: 10 daemon restarts each with `US` and
  `auto` on 2.4 GHz counting USB drops and upload, and one 5 GHz run showing throughput unchanged.
