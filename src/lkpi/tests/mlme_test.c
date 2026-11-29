/* SPDX-License-Identifier: BSD-3-Clause */
/* self-check for lkpi/mlme.c: once a PTK is in place, and after a rekey whose set_key fails, plaintext data is dropped */
#include "mlme.c"
#undef snprintf
#include <assert.h>

/* the USB and LED side of mlme.c: no dongle here */
bool lkpi_usb_present(struct usb_interface *i) { return true; }
struct usb_interface *lkpi_usb_probe(int timeout_ms) { return NULL; }
void lkpi_usb_remove(struct usb_interface *intf) {}
void rtwd_led_init(struct ieee80211_hw *hw) {}
void rtwd_led_set(struct ieee80211_hw *hw, bool on) {}
void rtwd_regd_auto(struct ieee80211_hw *hw) {}

static int set_key_ret, delivered;
static void f_tx(struct ieee80211_hw *h, struct ieee80211_tx_control *c, struct sk_buff *s) { kfree_skb(s); }
static int f_start(struct ieee80211_hw *h) { return 0; }
static void f_stop(struct ieee80211_hw *h, bool s) {}
static int f_add(struct ieee80211_hw *h, struct ieee80211_vif *v) { return 0; }
static void f_rm(struct ieee80211_hw *h, struct ieee80211_vif *v) {}
static void f_filter(struct ieee80211_hw *h, unsigned int c, unsigned int *t, u64 m) {}
static void f_wake(struct ieee80211_hw *h, struct ieee80211_txq *q) {}
static void f_flush(struct ieee80211_hw *h, struct ieee80211_vif *v, u32 q, bool d) {}
static int f_set_key(struct ieee80211_hw *h, enum set_key_cmd cmd, struct ieee80211_vif *v, struct ieee80211_sta *s,
		     struct ieee80211_key_conf *k)
{
	return cmd == SET_KEY ? set_key_ret : 0;
}
static const struct ieee80211_ops ops = { .tx = f_tx, .start = f_start, .stop = f_stop, .add_interface = f_add,
					  .remove_interface = f_rm, .configure_filter = f_filter, .wake_tx_queue = f_wake,
					  .flush = f_flush, .set_key = f_set_key };

static void on_rx(const uint8_t *eth, size_t len, bool eapol) { delivered++; }
static const struct rtwd_cb cb = { .rx = on_rx };
static const u8 ap[ETH_ALEN] = { 2, 0, 0, 0, 0, 1 }, me[ETH_ALEN] = { 2, 0, 0, 0, 0, 2 };

/* an unprotected IPv4 data frame from the AP, with FCS; seq differs each time so it is not a retry */
static void rx_plain(u16 seq)
{
	struct sk_buff *s = alloc_skb(64, GFP_KERNEL);
	struct ieee80211_hdr *h = skb_put_zero(s, 24);
	static const u8 llc[8] = { 0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00 };

	h->frame_control = cpu_to_le16(IEEE80211_FTYPE_DATA | IEEE80211_STYPE_DATA | IEEE80211_FCTL_FROMDS);
	memcpy(h->addr1, me, ETH_ALEN);
	memcpy(h->addr2, ap, ETH_ALEN);
	memcpy(h->addr3, ap, ETH_ALEN);
	h->seq_ctrl = cpu_to_le16(seq << 4);
	skb_put_data(s, llc, sizeof(llc));
	skb_put_zero(s, 20 + FCS_LEN);
	ieee80211_rx_napi(HW(), NULL, s, NULL);
}

/* a beacon or probe response heard during a scan */
static void rx_bss(u16 stype, u8 last)
{
	struct sk_buff *s = alloc_skb(64, GFP_KERNEL);
	struct ieee80211_mgmt *m = skb_put_zero(s, 40);

	m->frame_control = cpu_to_le16(IEEE80211_FTYPE_MGMT | stype);
	memset(m->bssid, 2, ETH_ALEN);
	m->bssid[5] = last;
	IEEE80211_SKB_RXCB(s)->freq = 2412;
	rx_mgmt(s);
	kfree_skb(s);
}

int main(void)
{
	static const u8 key[16] = { 1 };
	struct lkpi_vif *lv = kzalloc(sizeof(*lv), GFP_KERNEL);

	M.l = hw_to_local(ieee80211_alloc_hw(0, &ops));
	M.l->lv = lv;
	M.sta = kzalloc(sizeof(*M.sta), GFP_KERNEL);
	for (int tid = 0; tid < IEEE80211_NUM_TIDS; tid++)
		M.sta->sta.txq[tid] = &txq_alloc(M.l, &lv->vif, &M.sta->sta, tid)->txq;
	memcpy(lv->vif.addr, me, ETH_ALEN);
	memcpy(M.bssid, ap, ETH_ALEN);
	M.cb = &cb;
	M.assoc = M.authorized = M.rsn = true;

	rx_plain(1); /* no key yet: the frame is well formed and goes up */
	assert(delivered == 1);
	assert(rtwd_add_key(true, 0, WLAN_CIPHER_SUITE_CCMP, key, 16) == 0 && M.ptk);
	rx_plain(2); /* PTK in place */
	assert(delivered == 1);
	set_key_ret = -EIO;
	assert(rtwd_add_key(true, 0, WLAN_CIPHER_SUITE_CCMP, key, 16) != 0);
	assert(!M.ptk && M.txblock); /* the old key is gone and the new one never landed */
	rx_plain(3);
	assert(delivered == 1);

	/* a new scan reuses slots: a beacon must not lose to the last scan's probe response in its slot */
	M.scanning = true;
	rx_bss(IEEE80211_STYPE_PROBE_RESP, 0xa);
	M.nbss = 0; /* as rtwd_scan() does */
	rx_bss(IEEE80211_STYPE_BEACON, 0xb);
	assert(M.nbss == 1 && M.bss[0].bssid[5] == 0xb);
	M.scanning = false;
	puts("mlme_test ok");
	return 0;
}
