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

/* an unprotected data frame (IPv4, or EAPOL) from the AP, with FCS; seq differs each time so it is not a retry */
static void rx_plain(u16 seq, u16 proto)
{
	struct sk_buff *s = alloc_skb(64, GFP_KERNEL);
	struct ieee80211_hdr *h = skb_put_zero(s, 24);
	const u8 llc[8] = { 0xaa, 0xaa, 0x03, 0, 0, 0, proto >> 8, proto & 0xff };

	h->frame_control = cpu_to_le16(IEEE80211_FTYPE_DATA | IEEE80211_STYPE_DATA | IEEE80211_FCTL_FROMDS);
	memcpy(h->addr1, me, ETH_ALEN);
	memcpy(h->addr2, ap, ETH_ALEN);
	memcpy(h->addr3, ap, ETH_ALEN);
	h->seq_ctrl = cpu_to_le16(seq << 4);
	skb_put_data(s, llc, sizeof(llc));
	skb_put_zero(s, 20 + FCS_LEN);
	ieee80211_rx_napi(HW(), NULL, s, NULL);
}

/* a CCMP data frame the hardware already decrypted, IV and MIC still in place; to us, or broadcast with GTK kid */
static void rx_prot(u16 seq, u64 pn, bool mc, u8 kid)
{
	struct sk_buff *s = alloc_skb(96, GFP_KERNEL);
	struct ieee80211_hdr *h = skb_put_zero(s, 24);
	const u8 iv[8] = { pn, pn >> 8, 0, 0x20 | kid << 6, pn >> 16, pn >> 24, pn >> 32, pn >> 40 };
	const u8 llc[8] = { 0xaa, 0xaa, 0x03, 0, 0, 0, ETH_P_IP >> 8, ETH_P_IP & 0xff };

	h->frame_control = cpu_to_le16(IEEE80211_FTYPE_DATA | IEEE80211_STYPE_DATA | IEEE80211_FCTL_FROMDS |
				       IEEE80211_FCTL_PROTECTED);
	if (mc)
		memset(h->addr1, 0xff, ETH_ALEN);
	else
		memcpy(h->addr1, me, ETH_ALEN);
	memcpy(h->addr2, ap, ETH_ALEN);
	memcpy(h->addr3, ap, ETH_ALEN);
	h->seq_ctrl = cpu_to_le16(seq << 4);
	skb_put_data(s, iv, sizeof(iv));
	skb_put_data(s, llc, sizeof(llc));
	skb_put_zero(s, 20 + 8 + FCS_LEN);
	IEEE80211_SKB_RXCB(s)->flag = RX_FLAG_DECRYPTED;
	ieee80211_rx_napi(HW(), NULL, s, NULL);
}

/* the AP's broadcast deauth carrying a BIP MMIE signed with igtk under key ID 4 */
static void rx_bdeauth(const u8 igtk[16], u64 ipn)
{
	u8 f[44] = { 0xc0 }, b[40], mac[16];
	u8 *e = f + 26;
	struct sk_buff *s = alloc_skb(64, GFP_KERNEL);

	memset(f + 4, 0xff, ETH_ALEN);
	memcpy(f + 10, ap, ETH_ALEN);
	memcpy(f + 16, ap, ETH_ALEN);
	f[24] = 3;
	e[0] = 76, e[1] = 16, e[2] = 4;
	for (int i = 0; i < 6; i++)
		e[4 + i] = ipn >> (8 * i);
	b[0] = f[0], b[1] = f[1] & 0xc7; /* AAD as in bip_verify, then the body with the MIC zeroed */
	memcpy(b + 2, f + 4, 18);
	memcpy(b + 20, f + 24, sizeof(f) - 24);
	aes_cmac(igtk, b, sizeof(b), mac);
	memcpy(e + 10, mac, 8);
	skb_put_data(s, f, sizeof(f));
	rx_mgmt(s);
	kfree_skb(s);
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

	rx_plain(1, ETH_P_IP); /* no key yet: the frame is well formed and goes up */
	assert(delivered == 1);
	assert(rtwd_add_key(true, 0, WLAN_CIPHER_SUITE_CCMP, key, 16) == 0 && M.ptk);
	rx_plain(2, ETH_P_IP); /* PTK in place */
	assert(delivered == 1);
	rx_plain(4, ETH_P_PAE); /* a plaintext EAPOL-Key (its MIC guards it) still reaches the daemon */
	assert(delivered == 2);
	set_key_ret = -EIO;
	assert(rtwd_add_key(true, 0, WLAN_CIPHER_SUITE_CCMP, key, 16) != 0);
	assert(!M.ptk && M.txblock); /* the old key is gone and the new one never landed */
	rx_plain(3, ETH_P_IP);
	assert(delivered == 2);

	/* a CCMP GTK carries the AP's RSC after it: group replay starts above that counter, not at 0 */
	set_key_ret = 0;
	u8 gk[22] = { 1 };
	gk[16] = 5, gk[18] = 1; /* RSC 0x10005, little-endian */
	assert(rtwd_add_key(false, 1, WLAN_CIPHER_SUITE_CCMP, gk, 22) == 0 && M.gtk[1] && M.gtk_pn[1] == 0x10005);

	/* CCMP replay: a PN at or below the last one seen is dropped, unicast and group alike */
	assert(rtwd_add_key(true, 0, WLAN_CIPHER_SUITE_CCMP, key, 16) == 0 && M.ptk);
	delivered = 0;
	rx_prot(10, 7, false, 0);
	rx_prot(11, 7, false, 0); /* same PN, new sequence number: a replay, not a retry */
	rx_prot(12, 6, false, 0);
	assert(delivered == 1);
	rx_prot(13, 0x10005, true, 1); /* at the AP's RSC */
	assert(delivered == 1);
	rx_prot(14, 0x10006, true, 1);
	rx_prot(15, 0x10006, true, 1);
	assert(delivered == 2);

	/* PMF: a broadcast deauth counts only under a valid BIP MIC with an IPN above the last */
	u8 ik[22] = { 9 };
	ik[16] = 5; /* IPN 5 */
	assert(rtwd_add_key(false, 4, WLAN_CIPHER_SUITE_AES_CMAC, ik, 22) == 0 && M.igtk_ipn == 5);
	M.mfp = true;
	M.assoc = false; /* no link loss work here: M.igtk_ipn shows what was accepted */
	rx_bdeauth(ik, 5);
	assert(M.igtk_ipn == 5);
	rx_bdeauth(gk, 6); /* wrong key */
	assert(M.igtk_ipn == 5);
	rx_bdeauth(ik, 6);
	assert(M.igtk_ipn == 6);
	M.assoc = true;
	M.mfp = false;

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
