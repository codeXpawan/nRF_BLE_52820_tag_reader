/*
 * ble_beacon_tracker.c — nRF52840 (NCS v3.2.1)
 * EAX implementation verified against PyCryptodome AES.MODE_EAX
 * and Arduino EAX<AES128> library.
 */

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/drivers/uart.h>
#include <zephyr/kernel.h>
#include <psa/crypto.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

/* ── Constants ──────────────────────────────────────────────────── */
#define BLK                 16
#define MAX_DEVICES         100
#define PRESENCE_TIMEOUT_S  90
#define UART_MSG_MAX        96
#define UART_QUEUE_DEPTH    16

static const uint8_t AD_PREFIX[] = {
    0x05, 0x09, 0x52, 0x45, 0x50, 0x4c, 0x17, 0xff, 0x05, 0x05
};
#define AD_PREFIX_LEN       sizeof(AD_PREFIX)
#define EAX_PAYLOAD_LEN     20   /* 2 salt + 16 cipher + 2 tag */
#define PLAINTEXT_LEN       16
#define DEVICE_ID_LEN       16

static const uint8_t AES_KEY[16] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
};
static const uint8_t NONCE_COUNTER[4] = {0x12, 0x21, 0x12, 0x21};

/* ── Raw AES-ECB single block ───────────────────────────────────── */
static bool aes_ecb_block(const uint8_t in[BLK], uint8_t out[BLK])
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr,        PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr,        128);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attr,   PSA_ALG_ECB_NO_PADDING);

    psa_key_id_t kid;
    if (psa_import_key(&attr, AES_KEY, 16, &kid) != PSA_SUCCESS) {
        return false;
    }

    psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
    psa_status_t s = psa_cipher_encrypt_setup(&op, kid,
                                               PSA_ALG_ECB_NO_PADDING);
    if (s != PSA_SUCCESS) { psa_destroy_key(kid); return false; }

    size_t out_len = 0, fin_len = 0;
    s = psa_cipher_update(&op, in, BLK, out, BLK, &out_len);
    if (s != PSA_SUCCESS) {
        psa_cipher_abort(&op); psa_destroy_key(kid); return false;
    }
    s = psa_cipher_finish(&op, out + out_len, BLK - out_len, &fin_len);
    psa_destroy_key(kid);
    return (s == PSA_SUCCESS);
}

/* ── CMAC (manual, from raw AES-ECB) ───────────────────────────── */
static bool cmac_raw(const uint8_t *data, size_t data_len,
                     uint8_t out[BLK])
{
    /* Subkey generation: L = AES(0) */
    uint8_t L[BLK] = {0};
    if (!aes_ecb_block(L, L)) return false;

    /* K1 = L << 1 [XOR rb if overflow] */
    uint8_t K1[BLK];
    uint8_t carry = 0;
    for (int i = BLK - 1; i >= 0; i--) {
        K1[i] = (L[i] << 1) | carry;
        carry  = (L[i] >> 7) & 1;
    }
    if (carry) K1[BLK - 1] ^= 0x87;

    /* K2 = K1 << 1 [XOR rb if overflow] */
    uint8_t K2[BLK];
    carry = 0;
    for (int i = BLK - 1; i >= 0; i--) {
        K2[i] = (K1[i] << 1) | carry;
        carry  = (K1[i] >> 7) & 1;
    }
    if (carry) K2[BLK - 1] ^= 0x87;

    uint8_t acc[BLK] = {0};

    if (data_len == 0) {
        /* Empty: single padding block 0x80 00..00 XOR K2 */
        uint8_t pad[BLK] = {0x80, 0};
        for (int i = 0; i < BLK; i++) acc[i] = pad[i] ^ K2[i];
        return aes_ecb_block(acc, out);
    }

    size_t full_blocks = data_len / BLK;
    size_t rem         = data_len % BLK;
    size_t last_full   = (rem == 0) ? full_blocks - 1 : full_blocks;

    /* CBC-MAC all complete non-last blocks */
    for (size_t b = 0; b < last_full; b++) {
        for (int i = 0; i < BLK; i++) acc[i] ^= data[b * BLK + i];
        if (!aes_ecb_block(acc, acc)) return false;
    }

    /* Build and process last block */
    uint8_t last[BLK] = {0};
    if (rem == 0) {
        /* Exact multiple — XOR with K1 */
        memcpy(last, &data[last_full * BLK], BLK);
        for (int i = 0; i < BLK; i++) last[i] ^= K1[i];
    } else {
        /* Partial — pad then XOR with K2 */
        memcpy(last, &data[last_full * BLK], rem);
        last[rem] = 0x80;
        for (int i = 0; i < BLK; i++) last[i] ^= K2[i];
    }

    for (int i = 0; i < BLK; i++) acc[i] ^= last[i];
    return aes_ecb_block(acc, out);
}

/*
 * OMAC_t: CMAC over ([0x00 * 15 || t] || data)
 * Matches PyCryptodome EAX internal OMAC computation exactly.
 */
static bool omac_t(uint8_t t,
                   const uint8_t *data, size_t data_len,
                   uint8_t out[BLK])
{
    size_t  total = BLK + data_len;
    uint8_t *buf  = k_malloc(total);
    if (!buf) {
        printk("omac_t: k_malloc(%u) failed\n", (unsigned)total);
        return false;
    }

    memset(buf, 0, BLK);
    buf[BLK - 1] = t;                          /* tweak in last byte */
    if (data && data_len > 0) {
        memcpy(buf + BLK, data, data_len);
    }

    bool ok = cmac_raw(buf, total, out);
    k_free(buf);
    return ok;
}

/*
 * AES-CTR, counter starts at 1 (EAX spec), big-endian last 4 bytes.
 * Encrypt == Decrypt for CTR mode.
 */
static bool aes_ctr_run(const uint8_t nonce_block[BLK],
                         const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t ctr[BLK];
    memcpy(ctr, nonce_block, BLK);

    /*
     * EAX spec: the CTR initial block IS the raw OMAC_0(nonce) output.
     * Do NOT modify any bytes — N is used as-is as the first counter block.
     * The counter increments from there for subsequent blocks.
     * We were wrongly forcing last 4 bytes to 0x00000001 — removed.
     */

    size_t pos = 0;
    while (pos < len) {
        uint8_t ks[BLK];
        if (!aes_ecb_block(ctr, ks)) return false;

        size_t chunk = MIN(len - pos, (size_t)BLK);
        for (size_t i = 0; i < chunk; i++) {
            out[pos + i] = in[pos + i] ^ ks[i];
        }
        pos += chunk;

        /* Increment full 128-bit counter big-endian */
        for (int i = BLK - 1; i >= 0; i--) {
            if (++ctr[i]) break;
        }
    }
    return true;
}

/*
 * EAX-AES128 decrypt + verify.
 * Identical construction to:
 *   PyCryptodome: AES.new(key, AES.MODE_EAX, nonce, mac_len=2)
 *   Arduino:      EAX<AES128> setKey/setIV/decrypt/checkTag
 */
static bool eax_decrypt(const uint8_t  salt[2],
                         const uint8_t  ciphertext[PLAINTEXT_LEN],
                         const uint8_t  tag_in[2],
                         uint8_t        plaintext[PLAINTEXT_LEN])
{
    uint8_t nonce[6];
    memcpy(nonce, NONCE_COUNTER, 4);
    nonce[4] = salt[0];
    nonce[5] = salt[1];

    uint8_t N[BLK], H[BLK], C[BLK];

    if (!omac_t(0, nonce,      sizeof(nonce),  N)) return false;
    if (!omac_t(1, NULL,       0,              H)) return false;
    if (!omac_t(2, ciphertext, PLAINTEXT_LEN,  C)) return false;

    uint8_t tag[BLK];
    for (int i = 0; i < BLK; i++) tag[i] = N[i] ^ H[i] ^ C[i];

    /* Debug — remove after self-test passes */
//     printk("EAX N:   ");
//     for (int i=0;i<BLK;i++) printk("%02x",N[i]); printk("\n");
//     printk("EAX H:   ");
//     for (int i=0;i<BLK;i++) printk("%02x",H[i]); printk("\n");
//     printk("EAX C:   ");
//     for (int i=0;i<BLK;i++) printk("%02x",C[i]); printk("\n");
//     printk("EAX tag: %02x%02x (expected %02x%02x)\n",
//            tag[0], tag[1], tag_in[0], tag_in[1]);

    if (tag[0] != tag_in[0] || tag[1] != tag_in[1]) {
        return false;
    }

    return aes_ctr_run(N, ciphertext, plaintext, PLAINTEXT_LEN);
}

/* ── Self-test — run once at boot before scanning ───────────────── */
// static bool crypto_self_test(void)
// {
//     printk("--- EAX self-test ---\n");
//     printk("salt:   %02x%02x\n", TV_SALT[0], TV_SALT[1]);
//     printk("cipher: ");
//     for (int i=0;i<16;i++) printk("%02x",TV_CIPHER[i]); printk("\n");

//     uint8_t plain[PLAINTEXT_LEN];
//     bool ok = eax_decrypt(TV_SALT, TV_CIPHER, TV_TAG, plain);

//     if (!ok) {
//         printk("SELFTEST FAIL: tag rejected\n");
//         return false;
//     }

//     printk("got:      ");
//     for (int i=0;i<16;i++) printk("%02x",plain[i]); printk("\n");
//     printk("expected: ");
//     for (int i=0;i<16;i++) printk("%02x",TV_PLAIN[i]); printk("\n");

//     if (memcmp(plain, TV_PLAIN, PLAINTEXT_LEN) != 0) {
//         printk("SELFTEST FAIL: plaintext mismatch\n");
//         return false;
//     }

//     printk("SELFTEST PASS\n");
//     return true;
// }

/* ── UART ───────────────────────────────────────────────────────── */
const struct device *uart = DEVICE_DT_GET(DT_NODELABEL(uart0));

struct uart_msg { char text[UART_MSG_MAX]; };
K_MSGQ_DEFINE(uart_msgq, sizeof(struct uart_msg), UART_QUEUE_DEPTH, 4);
static volatile bool uart_tx_busy;
static struct uart_msg active_tx;

static void uart_cb(const struct device *dev,
                    struct uart_event *evt, void *user_data)
{
    ARG_UNUSED(dev); ARG_UNUSED(user_data);
    if (evt->type == UART_TX_DONE || evt->type == UART_TX_ABORTED) {
        uart_tx_busy = false;
    }
}

#define UART_STACK_SIZE 1024
K_THREAD_STACK_DEFINE(uart_stack, UART_STACK_SIZE);
static struct k_thread uart_thread_data;

static void uart_tx_thread(void *a, void *b, void *c)
{
    ARG_UNUSED(a); ARG_UNUSED(b); ARG_UNUSED(c);
    while (1) {
        k_msgq_get(&uart_msgq, &active_tx, K_FOREVER);
        while (uart_tx_busy) { k_sleep(K_MSEC(1)); }
        size_t len = strlen(active_tx.text);
        if (len == 0) continue;
        uart_tx_busy = true;
        uart_tx(uart, (const uint8_t *)active_tx.text,
                len, SYS_FOREVER_US);
    }
}

static void uart_send(const char *fmt, ...)
{
    struct uart_msg msg;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg.text, sizeof(msg.text), fmt, ap);
    va_end(ap);
    k_msgq_put(&uart_msgq, &msg, K_NO_WAIT);
}

/* ── Device table ───────────────────────────────────────────────── */
struct beacon_entry {
    bool                    active;
    uint8_t                 device_id[DEVICE_ID_LEN];
    uint8_t                 slot;
    struct k_work_delayable timeout_work;
};

static struct beacon_entry devices[MAX_DEVICES];
static K_MUTEX_DEFINE(dev_mutex);

static void beacon_timeout_handler(struct k_work *work)
{
    struct k_work_delayable *dwork = k_work_delayable_from_work(work);
    struct beacon_entry *e =
        CONTAINER_OF(dwork, struct beacon_entry, timeout_work);

    k_mutex_lock(&dev_mutex, K_FOREVER);
    if (e->active) {
        e->active = false;
        char id_hex[DEVICE_ID_LEN * 2 + 1];
        for (int i = 0; i < DEVICE_ID_LEN; i++) {
            snprintf(&id_hex[i*2], 3, "%02x", e->device_id[i]);
        }
        uart_send("GONE slot=%02u id=%s\r\n", e->slot, id_hex);
        printk("GONE slot=%02u id=%s\n", e->slot, id_hex);
    }
    k_mutex_unlock(&dev_mutex);
}

static void table_init(void)
{
    for (int i = 0; i < MAX_DEVICES; i++) {
        devices[i].active = false;
        devices[i].slot   = (uint8_t)i;
        k_work_init_delayable(&devices[i].timeout_work,
                              beacon_timeout_handler);
    }
}

static struct beacon_entry *find_or_alloc(const uint8_t *device_id)
{
    struct beacon_entry *free_slot = NULL;
    for (int i = 0; i < MAX_DEVICES; i++) {
        if (devices[i].active) {
            if (memcmp(devices[i].device_id,
                       device_id, DEVICE_ID_LEN) == 0) {
                return &devices[i];
            }
        } else if (!free_slot) {
            free_slot = &devices[i];
        }
    }
    return free_slot;
}

/* ── Crypto work queue ──────────────────────────────────────────── */
struct crypto_work_item {
    struct k_work  work;
    bt_addr_le_t   addr;
    int8_t         rssi;
    uint8_t        eax_payload[EAX_PAYLOAD_LEN];
};

#define CRYPTO_POOL_SIZE 8
static struct crypto_work_item crypto_pool[CRYPTO_POOL_SIZE];
static K_MUTEX_DEFINE(pool_mutex);

static struct crypto_work_item *pool_alloc(void)
{
    k_mutex_lock(&pool_mutex, K_FOREVER);
    for (int i = 0; i < CRYPTO_POOL_SIZE; i++) {
        if (!k_work_is_pending(&crypto_pool[i].work)) {
            k_mutex_unlock(&pool_mutex);
            return &crypto_pool[i];
        }
    }
    k_mutex_unlock(&pool_mutex);
    return NULL;
}

#define CRYPTO_STACK_SIZE 6144
K_THREAD_STACK_DEFINE(crypto_stack, CRYPTO_STACK_SIZE);
static struct k_work_q crypto_wq;

static void crypto_work_handler(struct k_work *work)
{
    struct crypto_work_item *item =
        CONTAINER_OF(work, struct crypto_work_item, work);

    const uint8_t *salt       = &item->eax_payload[0];
    const uint8_t *ciphertext = &item->eax_payload[2];
    const uint8_t *tag        = &item->eax_payload[18];

    uint8_t plaintext[PLAINTEXT_LEN];

    uint32_t start = k_cycle_get_32();

    if (!eax_decrypt(salt, ciphertext, tag, plaintext)) {
        return;
    }
    uint32_t end     = k_cycle_get_32();
    uint32_t cycles  = end - start;
    uint32_t freq    = sys_clock_hw_cycles_per_sec();
    uint32_t time_us = (uint32_t)(((uint64_t)cycles * 1000000) / freq);

    printk("decrypt: %u us (%u cycles) — OK\n",
           time_us, cycles);

    k_mutex_lock(&dev_mutex, K_FOREVER);
    struct beacon_entry *e = find_or_alloc(plaintext);
    if (!e) {
        k_mutex_unlock(&dev_mutex);
        printk("WARN: device table full\n");
        return;
    }
    
    if (!e->active) {
        e->active = true;
        memcpy(e->device_id, plaintext, DEVICE_ID_LEN);

        char id_hex[DEVICE_ID_LEN * 2 + 1];
        for (int i = 0; i < DEVICE_ID_LEN; i++) {
            snprintf(&id_hex[i*2], 3, "%02x", plaintext[i]);
        }
        char mac_str[BT_ADDR_LE_STR_LEN];
        bt_addr_le_to_str(&item->addr, mac_str, sizeof(mac_str));

        uart_send("NEW  slot=%02u id=%s mac=%s rssi=%d\r\n",
                  e->slot, id_hex, mac_str, (int)item->rssi);
        printk("NEW  slot=%02u id=%s mac=%s rssi=%d\n",
               e->slot, id_hex, mac_str, (int)item->rssi);
    }
    printk("PRESENCE slot=%02u rssi=%d\n",
           e->slot, (int)item->rssi);

    k_work_reschedule(&e->timeout_work,
                      K_SECONDS(PRESENCE_TIMEOUT_S));
    k_mutex_unlock(&dev_mutex);
}

/* ── BLE scanner — no crypto here ──────────────────────────────── */
static void device_found(const bt_addr_le_t *addr,
                          int8_t rssi, uint8_t type,
                          struct net_buf_simple *ad)
{
    if (ad->len < AD_PREFIX_LEN + EAX_PAYLOAD_LEN) return;

    const uint8_t *payload = NULL;
    for (size_t i = 0;
         i <= ad->len - AD_PREFIX_LEN - EAX_PAYLOAD_LEN; i++) {
        if (memcmp(&ad->data[i], AD_PREFIX, AD_PREFIX_LEN) == 0) {
            payload = &ad->data[i + AD_PREFIX_LEN];
            break;
        }
    }
    if (!payload) return;

    struct crypto_work_item *item = pool_alloc();
    if (!item) {
        printk("WARN: crypto pool exhausted\n");
        return;
    }

    bt_addr_le_copy(&item->addr, addr);
    item->rssi = rssi;
    memcpy(item->eax_payload, payload, EAX_PAYLOAD_LEN);
    k_work_submit_to_queue(&crypto_wq, &item->work);
}

/* ── Main ───────────────────────────────────────────────────────── */
int main(void)
{
    int err;

    /* Init crypto pool */
    for (int i = 0; i < CRYPTO_POOL_SIZE; i++) {
        k_work_init(&crypto_pool[i].work, crypto_work_handler);
    }

    /* Start crypto work queue */
    k_work_queue_start(&crypto_wq,
                       crypto_stack,
                       K_THREAD_STACK_SIZEOF(crypto_stack),
                       K_PRIO_COOP(6), NULL);
    k_thread_name_set(&crypto_wq.thread, "crypto_wq");

    table_init();

    if (!device_is_ready(uart)) {
        printk("UART not ready\n"); return 1;
    }
    err = uart_callback_set(uart, uart_cb, NULL);
    if (err) { printk("uart_callback_set failed\n"); return 1; }

    static uint8_t rx_buf[16];
    uart_rx_enable(uart, rx_buf, sizeof(rx_buf), 100);

    k_thread_create(&uart_thread_data, uart_stack,
                    K_THREAD_STACK_SIZEOF(uart_stack),
                    uart_tx_thread, NULL, NULL, NULL,
                    K_PRIO_COOP(7), 0, K_NO_WAIT);
    k_thread_name_set(&uart_thread_data, "uart_tx");

    uart_send("BLE Beacon Tracker (EAX) starting...\r\n");

    if (psa_crypto_init() != PSA_SUCCESS) {
        printk("psa_crypto_init failed\n"); return 1;
    }

    /* ── Verify crypto matches Python/ESP32 before scanning ── */
//     if (!crypto_self_test()) {
//         printk("Crypto self-test failed — halting\n");
//         return 1;
//     }

    err = bt_enable(NULL);
    if (err) { printk("BT init failed (%d)\n", err); return 1; }

    struct bt_le_scan_param scan_param = {
        .type     = BT_LE_SCAN_TYPE_PASSIVE,
        .options  = BT_LE_SCAN_OPT_FILTER_DUPLICATE,
        .interval = 1000,
        .window   = 1000,
    };

    err = bt_le_scan_start(&scan_param, device_found);
    if (err) { printk("Scan failed (%d)\n", err); return 1; }

    printk("Scanning...\n");
    uart_send("Scanning started\r\n");

    while (1) { k_sleep(K_SECONDS(10)); }
    return 0;
}