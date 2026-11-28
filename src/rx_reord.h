/*
 * rx_reord.h - Zero-heap static 802.11n/ac/ax RX BlockAck reorder window
 *
 * Preallocated 8 TIDs x 64-slot circular reorder buffers (zero dynamic heap
 * allocation on hot path), matching Linux aic8800_fdrv (SN_LESS, wsize=64).
 * From yokitea AIC8800WiFi.kext (BSD-3, see third_party/yokitea/LICENSE); chip-independent.
 */

#ifndef RX_REORD_H
#define RX_REORD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RX_REORD_TID_CNT     8U
#define RX_REORD_WINSIZE     64U
#define RX_REORD_SN_MASK     0x0FFFU
#define RX_REORD_SN_UNINIT   0xFFFFU
#define RX_REORD_TIMEOUT_MS  50U

/* 12-bit modular less-than matching rwnx_rx.h SN_LESS(a, b) */
static inline bool rx_reord_sn_less(uint16_t a, uint16_t b) {
    return (((uint16_t)(a - b)) & 0x0800U) != 0U;
}

typedef void (*rx_reord_deliver_fn)(void *head_pkt, uint32_t total_bytes, void *ctx);
typedef void (*rx_reord_append_fn)(void *tail_pkt, void *new_pkt);
typedef void (*rx_reord_drop_fn)(void *head_pkt, void *ctx);

typedef struct {
    void    *head;
    void    *tail;
    uint32_t total_bytes;
    uint16_t sn;
    uint8_t  occupied;
    uint8_t  reserved;
} rx_reord_slot_t;

typedef struct {
    uint16_t         ind_sn;
    uint16_t         pending_count;
    uint16_t         stuck_sn; /* ind_sn at the last timeout tick: a hole is skipped only once it has waited a full tick */
    uint16_t         drop_sn;  /* SN of the last first subframe dropped as a duplicate: its A-MSDU tail goes too */
    rx_reord_slot_t slots[RX_REORD_WINSIZE];
} rx_reord_tid_t;

typedef struct {
    rx_reord_tid_t tids[RX_REORD_TID_CNT];
    uint64_t        delivered_in_order;
    uint64_t        buffered_reorders;
    uint64_t        dup_drops;
    uint64_t        timeout_flushes;
    uint64_t        window_jumps;
} rx_reord_t;

static inline void rx_reord_init(rx_reord_t *r) {
    if (!r) {
        return;
    }
    memset(r, 0, sizeof(*r));
    for (uint8_t t = 0U; t < RX_REORD_TID_CNT; ++t) {
        r->tids[t].ind_sn = RX_REORD_SN_UNINIT;
        r->tids[t].stuck_sn = RX_REORD_SN_UNINIT;
        r->tids[t].drop_sn = RX_REORD_SN_UNINIT;
    }
}

static inline void rx_reord_drain_contiguous(rx_reord_t *r,
                                             rx_reord_tid_t *q,
                                             rx_reord_deliver_fn deliver,
                                             void *ctx) {
    while (q->pending_count > 0U && q->ind_sn != RX_REORD_SN_UNINIT) {
        rx_reord_slot_t *s = &q->slots[q->ind_sn & (RX_REORD_WINSIZE - 1U)];
        if (!s->occupied || s->sn != q->ind_sn) {
            break;
        }
        void *head = s->head;
        const uint32_t bytes = s->total_bytes;
        memset(s, 0, sizeof(*s));
        q->pending_count--;
        q->ind_sn = (uint16_t)((q->ind_sn + 1U) & RX_REORD_SN_MASK);
        if (deliver && head) {
            deliver(head, bytes, ctx);
        }
        r->delivered_in_order++;
    }
}

/*
 * Flush all pending packets in a single TID (in SN order, starting at ind_sn)
 * and reset ind_sn to uninitialized. Call with drop=true to discard instead of
 * delivering (e.g., on disconnect/stop).
 */
static inline void rx_reord_flush_tid(rx_reord_t *r,
                                      uint8_t tid,
                                      bool drop_only,
                                      rx_reord_deliver_fn deliver,
                                      rx_reord_drop_fn drop,
                                      void *ctx) {
    if (!r || tid >= RX_REORD_TID_CNT) {
        return;
    }
    rx_reord_tid_t *q = &r->tids[tid];
    if (q->pending_count > 0U && q->ind_sn != RX_REORD_SN_UNINIT) {
        for (uint16_t step = 0U; step < RX_REORD_WINSIZE && q->pending_count > 0U; ++step) {
            const uint16_t cur_sn = (uint16_t)((q->ind_sn + step) & RX_REORD_SN_MASK);
            rx_reord_slot_t *s = &q->slots[cur_sn & (RX_REORD_WINSIZE - 1U)];
            if (s->occupied) {
                void *head = s->head;
                const uint32_t bytes = s->total_bytes;
                memset(s, 0, sizeof(*s));
                q->pending_count--;
                if (drop_only) {
                    if (drop && head) {
                        drop(head, ctx);
                    }
                } else {
                    if (deliver && head) {
                        deliver(head, bytes, ctx);
                    }
                    r->delivered_in_order++;
                }
            }
        }
    }
    memset(q->slots, 0, sizeof(q->slots));
    q->pending_count = 0U;
    q->ind_sn        = RX_REORD_SN_UNINIT;
    q->stuck_sn      = RX_REORD_SN_UNINIT;
    q->drop_sn       = RX_REORD_SN_UNINIT;
}

/* new BA session: the window starts at the ADDBA SSN, as in mac80211, so a lost first frame is not
   skipped and its retry is not dropped as a dup */
static inline void rx_reord_start_tid(rx_reord_t *r, uint8_t tid, uint16_t ssn,
                                      rx_reord_deliver_fn deliver, rx_reord_drop_fn drop, void *ctx) {
    rx_reord_flush_tid(r, tid, false, deliver, drop, ctx);
    if (r && tid < RX_REORD_TID_CNT) {
        r->tids[tid].ind_sn = ssn & RX_REORD_SN_MASK;
    }
}

static inline void rx_reord_flush_all(rx_reord_t *r,
                                      bool drop_only,
                                      rx_reord_deliver_fn deliver,
                                      rx_reord_drop_fn drop,
                                      void *ctx) {
    if (!r) {
        return;
    }
    for (uint8_t t = 0U; t < RX_REORD_TID_CNT; ++t) {
        rx_reord_flush_tid(r, t, drop_only, deliver, drop, ctx);
    }
}

/*
 * Called every RX_REORD_TIMEOUT_MS while frames are buffered. A TID whose window has not moved since
 * the previous call skips its hole; one that moved (the hole filled, a newer one opened) gets a full
 * timeout first, or a retry 1 ms away would be skipped and reach TCP out of order.
 * Returns true if any TID still has buffered future packets needing re-arm.
 */
static inline bool rx_reord_timeout_flush(rx_reord_t *r,
                                          rx_reord_deliver_fn deliver,
                                          void *ctx) {
    if (!r) {
        return false;
    }
    bool any_pending = false;
    for (uint8_t t = 0U; t < RX_REORD_TID_CNT; ++t) {
        rx_reord_tid_t *q = &r->tids[t];
        if (q->pending_count == 0U || q->ind_sn == RX_REORD_SN_UNINIT) {
            continue;
        }
        if (q->stuck_sn != q->ind_sn) {
            q->stuck_sn = q->ind_sn;
            any_pending = true;
            continue;
        }
        bool advanced = false;
        for (uint16_t step = 0U; step < RX_REORD_WINSIZE; ++step) {
            const uint16_t probe = (uint16_t)((q->ind_sn + step) & RX_REORD_SN_MASK);
            const rx_reord_slot_t *s = &q->slots[probe & (RX_REORD_WINSIZE - 1U)];
            if (s->occupied && s->sn == probe) {
                q->ind_sn = probe;
                advanced = true;
                break;
            }
        }
        if (advanced) {
            r->timeout_flushes++;
            rx_reord_drain_contiguous(r, q, deliver, ctx);
        }
        if (q->pending_count > 0U) {
            any_pending = true;
        }
    }
    return any_pending;
}

/*
 * Process one incoming Ethernet packet through the BlockAck reorder window.
 * Caller owns `pkt`; `reord` either delivers immediately, stores it into the
 * slot ring (returning needs_timer = true if buffered out-of-order), or drops
 * duplicates via `drop`.
 */
static inline void rx_reord_submit(rx_reord_t *r,
                                   uint8_t tid,
                                   uint16_t sn,
                                   void *pkt,
                                   uint32_t pkt_bytes,
                                   bool same_mpdu_subframe,
                                   rx_reord_deliver_fn deliver,
                                   rx_reord_append_fn append,
                                   rx_reord_drop_fn drop,
                                   void *ctx,
                                   bool *out_needs_timer) {
    if (out_needs_timer) {
        *out_needs_timer = false;
    }
    if (!r || !pkt) {
        return;
    }
    if (tid >= RX_REORD_TID_CNT) {
        if (deliver) {
            deliver(pkt, pkt_bytes, ctx);
        }
        return;
    }

    sn &= RX_REORD_SN_MASK;
    rx_reord_tid_t *q = &r->tids[tid];

    /* Continuation subframes of an A-MSDU share the same MPDU SN */
    if (same_mpdu_subframe) {
        if (sn == q->drop_sn) { /* tail of an A-MSDU retry whose first subframe was dropped */
            r->dup_drops++;
            if (drop) {
                drop(pkt, ctx);
            }
            if (out_needs_timer) {
                *out_needs_timer = (q->pending_count > 0U);
            }
            return;
        }
        rx_reord_slot_t *s = &q->slots[sn & (RX_REORD_WINSIZE - 1U)];
        if (s->occupied && s->sn == sn && append) {
            append(s->tail, pkt);
            s->tail         = pkt;
            s->total_bytes += pkt_bytes;
            if (out_needs_timer) {
                *out_needs_timer = (q->pending_count > 0U);
            }
            return;
        }
        /* First subframe was already delivered in-order; deliver tail subframe immediately */
        if (deliver) {
            deliver(pkt, pkt_bytes, ctx);
        }
        return;
    }

    q->drop_sn = RX_REORD_SN_UNINIT;
    if (q->ind_sn == RX_REORD_SN_UNINIT) {
        q->ind_sn = sn;
    }

    /* Behind expected window. Within two windows it is an AP retry of a frame already handed up: a second
     * copy makes TCP send dup ACKs and the sender cuts cwnd, so drop it as mac80211 does. Further back is a
     * restarted session: deliver without stalling. */
    if (rx_reord_sn_less(sn, q->ind_sn)) {
        if ((uint16_t)((q->ind_sn - sn) & RX_REORD_SN_MASK) <= 2U * RX_REORD_WINSIZE) {
            r->dup_drops++;
            q->drop_sn = sn;
            if (drop) {
                drop(pkt, ctx);
            }
            if (out_needs_timer) {
                *out_needs_timer = (q->pending_count > 0U);
            }
            return;
        }
        if (deliver) {
            deliver(pkt, pkt_bytes, ctx);
        }
        r->delivered_in_order++;
        if (out_needs_timer) {
            *out_needs_timer = (q->pending_count > 0U);
        }
        return;
    }

    /* Exact expected SN: deliver immediately and drain contiguous successor slots */
    if (sn == q->ind_sn) {
        if (deliver) {
            deliver(pkt, pkt_bytes, ctx);
        }
        r->delivered_in_order++;
        q->ind_sn = (uint16_t)((q->ind_sn + 1U) & RX_REORD_SN_MASK);
        rx_reord_drain_contiguous(r, q, deliver, ctx);
        if (out_needs_timer) {
            *out_needs_timer = (q->pending_count > 0U);
        }
        return;
    }

    /* Ahead of window: check if window advance jump is required */
    const uint16_t dist = (uint16_t)((sn - q->ind_sn) & RX_REORD_SN_MASK);
    if (dist >= RX_REORD_WINSIZE) {
        r->window_jumps++;
        const uint16_t new_ind = (uint16_t)((sn - (RX_REORD_WINSIZE - 1U)) & RX_REORD_SN_MASK);
        while (q->ind_sn != new_ind) {
            rx_reord_slot_t *s = &q->slots[q->ind_sn & (RX_REORD_WINSIZE - 1U)];
            if (s->occupied) {
                void *head = s->head;
                const uint32_t bytes = s->total_bytes;
                memset(s, 0, sizeof(*s));
                q->pending_count--;
                if (deliver && head) {
                    deliver(head, bytes, ctx);
                }
                r->delivered_in_order++;
            }
            q->ind_sn = (uint16_t)((q->ind_sn + 1U) & RX_REORD_SN_MASK);
        }
        /* Flush any newly aligned head slots up to first gap */
        rx_reord_drain_contiguous(r, q, deliver, ctx);
    }

    rx_reord_slot_t *dst = &q->slots[sn & (RX_REORD_WINSIZE - 1U)];
    if (dst->occupied) {
        if (dst->sn == sn) {
            /* Duplicate 802.11 retry of an already-buffered SN */
            r->dup_drops++;
            q->drop_sn = sn;
            if (drop) {
                drop(pkt, ctx);
            }
            if (out_needs_timer) {
                *out_needs_timer = (q->pending_count > 0U);
            }
            return;
        }
        /* Stale slot eviction fallback */
        void *old_head = dst->head;
        const uint32_t old_bytes = dst->total_bytes;
        memset(dst, 0, sizeof(*dst));
        q->pending_count--;
        if (deliver && old_head) {
            deliver(old_head, old_bytes, ctx);
        }
    }

    dst->head        = pkt;
    dst->tail        = pkt;
    dst->total_bytes = pkt_bytes;
    dst->sn          = sn;
    dst->occupied    = 1U;
    q->pending_count++;
    r->buffered_reorders++;

    if (out_needs_timer) {
        *out_needs_timer = (q->pending_count > 0U);
    }
}

#ifdef __cplusplus
}
#endif

#endif /* RX_REORD_H */
