/* SPDX-License-Identifier: BSD-3-Clause */
/* self-check for lkpi/rtw89_regd.c: auto keeps the US entry but takes ETSI on 2.4 GHz */
#include "../rtw89_regd.c"
#undef snprintf
#include <assert.h>
#include <string.h>

static int txpwr_calls;
void rtw89_core_set_chip_txpwr(struct rtw89_dev *rtwdev) { txpwr_calls++; }

int main(void)
{
	static const struct rtw89_regd us = { .alpha2 = "US", .txpwr_regd = { RTW89_FCC, RTW89_FCC, RTW89_FCC } };
	struct rtw89_dev *rtwdev = calloc(1, sizeof(*rtwdev));
	struct ieee80211_hw hw = { .priv = rtwdev };
	const struct rtw89_regd *r;

	rtwdev->regulatory.regd = &us;
	rtwd_regd_auto(&hw);
	r = rtwdev->regulatory.regd;
	assert(r != &us && !strcmp(r->alpha2, "US"));
	assert(r->txpwr_regd[RTW89_BAND_2G] == RTW89_ETSI);
	assert(r->txpwr_regd[RTW89_BAND_5G] == RTW89_FCC && r->txpwr_regd[RTW89_BAND_6G] == RTW89_FCC);
	assert(us.txpwr_regd[RTW89_BAND_2G] == RTW89_FCC && txpwr_calls == 1);

	rtwd_regd_auto(&hw); /* already swapped: nothing to do */
	assert(rtwdev->regulatory.regd == r && r->txpwr_regd[RTW89_BAND_5G] == RTW89_FCC && txpwr_calls == 1);

	rtwdev->regulatory.regd = &us; /* a reopen hints US again */
	rtwd_regd_auto(&hw);
	assert(rtwdev->regulatory.regd == r && r->txpwr_regd[RTW89_BAND_2G] == RTW89_ETSI && txpwr_calls == 2);

	rtwdev->regulatory.regd = &us;
	rtwdev->regulatory.programmed = true; /* the efuse country wins */
	rtwd_regd_auto(&hw);
	assert(rtwdev->regulatory.regd == &us && txpwr_calls == 2);
	puts("regd_test ok");
	return 0;
}
