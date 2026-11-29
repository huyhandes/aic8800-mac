/* SPDX-License-Identifier: BSD-3-Clause */
/* self-check for the AIC command path: a CFM completes the command, a lost CFM restarts the worker */
#include <assert.h>
#include <libusb.h>
#include "aic8800_abi.h"
#undef AIC_CMD_TX_TIMEOUT_MS
#define AIC_CMD_TX_TIMEOUT_MS 1000U /* keep the lost-CFM case to 1 s */
static int fake_bulk(libusb_device_handle *h, unsigned char ep, unsigned char *d, int len, int *done, unsigned int to);
#define libusb_bulk_transfer fake_bulk
#include "aic8800/drv_aic8800.c"
#undef libusb_bulk_transfer

int wifi_usb_lock(struct libusb_device *dev) { return -1; } /* usb_open is not reached here */

static bool answer;
static int gone_calls;
static void t_gone(void) { gone_calls++; }
static const struct wifi_drv_events t_ev = { .gone = t_gone };

/* the dongle takes the command; with answer set, its CFM arrives before the OUT transfer returns */
static int fake_bulk(libusb_device_handle *h, unsigned char ep, unsigned char *d, int len, int *done, unsigned int to)
{
	*done = len;
	if (answer && len > 0) {
		aic_ipc_e2a_msg_hdr_t hdr = { .id = AIC_ME_SET_PS_MODE_CFM, .pattern = AIC_IPC_MSGE2A_VALID_PAT };
		on_cfg_pkt(AIC_USB_TYPE_CFG_CMD_RSP, (const uint8_t *)&hdr, sizeof(hdr), NULL);
	}
	return 0;
}

int main(void)
{
	uint8_t mode = 0;

	ev = &t_ev;
	aic_lmac_cmd_matcher_init(&a.matcher);
	answer = true;
	assert(send_cmd(AIC_ME_SET_PS_MODE_REQ, AIC_TASK_ME, &mode, 1, AIC_ME_SET_PS_MODE_CFM, NULL, 0, NULL) == 0);
	assert(gone_calls == 0);
	answer = false;
	assert(send_cmd(AIC_ME_SET_PS_MODE_REQ, AIC_TASK_ME, &mode, 1, AIC_ME_SET_PS_MODE_CFM, NULL, 0, NULL) == -ETIMEDOUT);
	assert(gone_calls == 1);
	puts("aic_cmd_test ok");
	return 0;
}
