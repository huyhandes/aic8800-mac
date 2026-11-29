// SPDX-License-Identifier: BSD-3-Clause
/* The RTL8852BU's default TX power tables. Realtek's US (FCC) table holds 5 GHz channels 112-128 up where the
   world/ETSI table caps them at 7 dBm, but on 2.4 GHz it drives the dongle harder than a bus-powered hub feeds,
   and ETSI gave more upload there (105 against 79 Mbit/s). rtw89 has no country with that mix, so keep the
   hinted US entry and take ETSI on 2.4 GHz only. Caller holds the wiphy lock, after the US hint has applied. */
#include "core.h"

void rtwd_regd_auto(struct ieee80211_hw *hw)
{
	static struct rtw89_regd mix;
	struct rtw89_dev *rtwdev = hw->priv;
	struct rtw89_regulatory_info *reg = &rtwdev->regulatory;

	if (reg->programmed || reg->regd == &mix) /* the efuse country wins; already swapped */
		return;
	mix = *reg->regd;
	mix.txpwr_regd[RTW89_BAND_2G] = RTW89_ETSI;
	reg->regd = &mix;
	rtw89_core_set_chip_txpwr(rtwdev);
}
