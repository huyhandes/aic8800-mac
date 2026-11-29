# RTL8852BU TX power default

## Why

The RTL8852BU picks its TX power from Realtek's per-country tables. The driver reads the country from
`WIFI_CONF_DIR/country` and uses `US` when the file is missing. US was chosen because the ETSI table (VN and
most of the world) holds 5 GHz channels 112 to 128 to 7 dBm, too weak for the AP to hear.

On 2.4 GHz the dongle and its bus-powered hub drop off USB under load. The suspected cause is the US (FCC)
table driving the dongle harder than the hub can feed; no test has yet compared drop counts between tables
(the 2026-11-29 VN run was invalid, the country was written after the dongle had opened). At close range the
ETSI 2.4 GHz table also gave more upload: median 105 against 79 Mbit/s over 10 restarts each. TP-Link rates
the TX20U Nano at 10 dBm (FCC) on both bands.

## Goals

- A default that uses the ETSI table on 2.4 GHz and the FCC table on 5 GHz, so no user has to touch a setting
  to avoid the 2.4 GHz drop or the weak 5 GHz channels.

## Non-goals

- A menu setting. The user decided on 2026-11-29 that a good default makes it unnecessary. The existing
  `country` file stays as a manual override and is not documented further.
- The AIC8800D80. Its firmware has no per-country table here.
- Changing the vendored rtw89 sources under `third_party/rtw89`.

## Anti-goals

- Slower plug-in or connect. No added scan, firmware reload or USB reset.
- Lower 5 GHz throughput than today's US default.
- Shipping the new default if it does not drop less, or uploads less, on 2.4 GHz than US.

## Approaches

1. Menu with US, VN and others, default US. Rejected: 2.4 GHz keeps the US table until a user finds the
   setting.
2. Default "auto": ETSI on 2.4 GHz, FCC on 5 GHz. Picked by the user on 2026-11-29, without a menu.
3. Cap TX power to the 10 dBm spec. Rejected: it also cuts 5 GHz range.

## Design

- `country()` in `src/rtw89/drv_rtw89.c`: no file, an unreadable file or `auto` means auto. Two letters keep
  today's behaviour.
- Auto: the driver hints `US` as today, then the shim swaps `rtwdev->regulatory.regd` for a static
  `struct rtw89_regd` with 2G = `RTW89_ETSI`, 5G = `RTW89_FCC`, 6G = `RTW89_FCC`, and reapplies TX power
  (`rtw89_core_set_chip_txpwr`) under the wiphy lock, once at open. This lives in a shim file next to
  `src/lkpi/rtw89_led.c`, which already reaches rtw89 internals.
- INSTALL settings table: the `country` row says the default is auto.
- Version bump and release are a separate decision after the hardware test.

## Left to the builder

- Whether `rtw89_regd_apply_policy_*` needs rerunning after the swap.
- Test: a unit check that auto yields ETSI on 2G and FCC on 5G. Hardware, on the same hub state: 10 daemon
  restarts each with `US` and auto on 2.4 GHz, counting USB drops and measuring upload, and one 5 GHz run
  showing throughput unchanged.
