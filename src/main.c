/*
 * ble_beacon_tracker.c — nRF52840 (NCS v3.2.1)
 *
 * Receiver for TI-stack tags. Advertising payload (29 bytes):
 *
 *   [0..8]   02 01 05 19 16 50 4C 52 45   fixed prefix (flags + service data hdr)
 *   [9..10]  battery (2 bytes, forwarded raw)
 *   [11..12] random  (2 bytes)
 *   [13..28] cipher  (16 bytes)
 *
 * Tag side:
 *   session_key = LL_Encrypt(KEY, block(random ^ 0xC0DE))
 *   cipher      = LL_Encrypt(session_key, plain_id)
 * Receiver side does the same, then AES-decrypts `cipher` with session_key.
 *
 * NOTE: single-block AES has NO authentication. Any packet with the right
 * prefix "decrypts" to something. See id_plausible().
 */

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/kernel.h>
#include <psa/crypto.h>
#include <string.h>
#include <zephyr/drivers/spi.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/sys/printk.h>
#include <hal/nrf_gpio.h>
#include <zephyr/init.h>

/* ── SPI slave + INT pin ────────────────────────────────────────── */
#define INT_PIN  03    /* P0.03 → ESP32 GPIO4
                        * HIGH when data ready, LOW when consumed   */

static const struct device *spis_dev;
static const struct device *gpio_dev;

#if DT_NODE_EXISTS(DT_NODELABEL(at2401c_txen)) && \
    DT_NODE_EXISTS(DT_NODELABEL(at2401c_rxen))
#define HAS_AT2401C 1
static const struct gpio_dt_spec at2401c_txen =
    GPIO_DT_SPEC_GET(DT_NODELABEL(at2401c_txen), gpios);
static const struct gpio_dt_spec at2401c_rxen =
    GPIO_DT_SPEC_GET(DT_NODELABEL(at2401c_rxen), gpios);
#else
#define HAS_AT2401C 0
#endif

static const struct spi_config spis_cfg = {
    .operation = SPI_OP_MODE_SLAVE  |
                 SPI_WORD_SET(8)    |
                 SPI_TRANSFER_MSB,
    .frequency = 0,    /* ignored in slave mode */
    .slave     = 0,
};

static int at2401c_set_rx(void)
{
#if HAS_AT2401C
    int ret = gpio_pin_set_dt(&at2401c_txen, 0);
    if (ret) return ret;
    return gpio_pin_set_dt(&at2401c_rxen, 1);
#else
    return 0;
#endif
}

static int at2401c_init(void)
{
#if HAS_AT2401C
    if (!gpio_is_ready_dt(&at2401c_txen) ||
        !gpio_is_ready_dt(&at2401c_rxen)) {
        printk("AT2401C GPIOs not ready\n");
        return -ENODEV;
    }

    int ret = gpio_pin_configure_dt(&at2401c_txen, GPIO_OUTPUT_INACTIVE);
    if (ret) return ret;

    ret = gpio_pin_configure_dt(&at2401c_rxen, GPIO_OUTPUT_INACTIVE);
    if (ret) return ret;

    ret = at2401c_set_rx();
    if (ret) return ret;

    printk("AT2401C set to RX mode\n");
#endif
    return 0;
}

/* ── Constants ──────────────────────────────────────────────────── */
#define BLK                 16
#define MAX_DEVICES         200
#define PRESENCE_TIMEOUT_S  90
#define CLEANUP_PERIOD_S    1
#define SPI_PKT_SIZE        32
#define SPI_QUEUE_DEPTH     16
#define VERBOSE_LOGS        1

/* First 9 bytes of the advertising payload (flags + service-data header
 * + UUIDs 0x504C / 0x5245 as the tag sends them).                      */
static const uint8_t AD_PREFIX[] = {
    0x02, 0x01, 0x05, 0x19, 0x16, 0x50, 0x4C, 0x52, 0x45
};
#define AD_PREFIX_LEN       sizeof(AD_PREFIX)          /* 9  */

#define BATT_LEN            2
#define RANDOM_LEN          2
#define CIPHER_LEN          16
#define DEVICE_ID_LEN       16
#define TAG_PAYLOAD_LEN     (BATT_LEN + RANDOM_LEN + CIPHER_LEN)   /* 20 */
#define AD_TOTAL_LEN        (AD_PREFIX_LEN + TAG_PAYLOAD_LEN)      /* 29 */

#define PKT_NEW       0x01
#define PKT_GONE      0x02

/* ── Crypto scheme knobs — must match the tag ───────────────────── */

/* Same value as `key` in the tag firmware. */
static const uint8_t TAG_KEY[16] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
};

#define RANDOM_XOR_MASK     0xC0DE

/* Byte order of the 2 random bytes inside the advertising packet.
 * 0: packet[11] = LSB, packet[12] = MSB
 * 1: packet[11] = MSB, packet[12] = LSB                                */
#define RANDOM_BIG_ENDIAN   0

/*
 * TI's LL_Encrypt() implements HCI_LE_Encrypt, which (like Zephyr's
 * bt_encrypt_le) may byte-reverse key, plaintext and output around a
 * standard AES-128. I could not verify this for your TI stack version.
 *   1 = LL_Encrypt reverses all three arrays
 *   0 = LL_Encrypt is plain AES on the arrays as given
 * Determine it on the tag with the FIPS-197 vector (see notes):
 *   key 00 01 .. 0f, pt 00 11 22 .. ff → standard AES = 69 c4 e0 d8 ...
 *   If LL_Encrypt returns 69 c4 e0 d8 ... → 0, else if it returns the
 *   reverse (... c5 55 b4 70 ... 5a) / differs → 1.
 */
#define TI_LL_REVERSES      1

// static psa_key_id_t root_key_id;

// static void ti_xfrm(const uint8_t in[BLK], uint8_t out[BLK])
// {
// #if TI_LL_REVERSES
//     uint8_t t[BLK];
//     for (int i = 0; i < BLK; i++) t[i] = in[BLK - 1 - i];
//     memcpy(out, t, BLK);
// #else
//     if (in != out) memcpy(out, in, BLK);
// #endif
// }

static psa_key_id_t import_aes_key(const uint8_t raw[BLK], psa_key_usage_t usage)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id = PSA_KEY_ID_NULL;

    psa_set_key_type(&attr,        PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr,        128);
    psa_set_key_usage_flags(&attr, usage);
    psa_set_key_algorithm(&attr,   PSA_ALG_ECB_NO_PADDING);

    if (psa_import_key(&attr, raw, BLK, &id) != PSA_SUCCESS) {
        return PSA_KEY_ID_NULL;
    }
    return id;
}

// static bool aes_key_init(void)
// {
//     uint8_t raw[BLK];
//     ti_xfrm(TAG_KEY, raw);
//     root_key_id = import_aes_key(raw, PSA_KEY_USAGE_ENCRYPT);
//     return root_key_id != PSA_KEY_ID_NULL;
// }

/*
 * Optional sanity filter. AES-ECB has no MAC, so garbage with the right
 * 9-byte prefix still produces a 16-byte "ID" and would consume a slot.
 * Ideas: whitelist of known IDs, magic byte, or CRC8 in the last plaintext
 * byte (requires a tag-side change). Default: accept everything.
 */
static bool id_plausible(const uint8_t id[DEVICE_ID_LEN])
{
    ARG_UNUSED(id);
    return true;
}

/*
 * Mirrors the tag:
 *   LL_Encrypt(key, {random^0xC0DE, 0 x14}, session_key);
 *   LL_Encrypt(session_key, plain, cipher);
 * and inverts the second step.
 */

 int aes128_encrypt(const uint8_t key[16],
                   const uint8_t plaintext[16],
                   uint8_t ciphertext[16])
{
    psa_status_t status;
    psa_key_id_t key_id;
    size_t output_len;

    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;

    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 128);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECB_NO_PADDING);

    status = psa_import_key(
        &attr,
        key,
        16,
        &key_id
    );

    psa_reset_key_attributes(&attr);

    if (status != PSA_SUCCESS) {
        return -1;
    }

    status = psa_cipher_encrypt(
        key_id,
        PSA_ALG_ECB_NO_PADDING,
        plaintext,
        16,
        ciphertext,
        16,
        &output_len
    );

    psa_destroy_key(key_id);

    if (status != PSA_SUCCESS || output_len != 16) {
        return -2;
    }

    return 0;
}
static bool tag_decode(const uint8_t rnd[RANDOM_LEN],
                       const uint8_t cipher[CIPHER_LEN],
                       uint8_t id[DEVICE_ID_LEN])
{
    // printk("tag_decode rnd=%02x%02x cipher=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
    //        rnd[0], rnd[1], cipher[0], cipher[1], cipher[2], cipher[3],
    //        cipher[4], cipher[5], cipher[6], cipher[7], cipher[8], cipher[9],
    //        cipher[10], cipher[11], cipher[12], cipher[13], cipher[14],
    //        cipher[15]);
    uint16_t r = RANDOM_BIG_ENDIAN ? (uint16_t)((rnd[0] << 8) | rnd[1])
                                   : (uint16_t)((rnd[1] << 8) | rnd[0]);
    
    // printk("tag_decode r=%d\n", r);
    r ^= RANDOM_XOR_MASK;

    // printk("tag_decode_XOR r=%d\n", r);

    /* 16-byte block the tag must feed to LL_Encrypt: LE image of the
     * uint16_t, rest zero. (Your current tag code passes a pointer to a
     * 2-byte variable, so 14 bytes are stack garbage — fix the tag.)   */
    uint8_t blk[BLK] = {0};
    blk[0] = (uint8_t)(r & 0xFF);
    blk[1] = (uint8_t)(r >> 8);

    uint8_t out[BLK];

    // printk("blk:");
    // for (int i = 0; i < 16; i++) printk("%02x", blk[i]);
    // printk("\n");
    size_t  olen = 0;

    /* Step 1: session key (the array LL_Encrypt would hand back) */
    // if (psa_cipher_encrypt(root_key_id, PSA_ALG_ECB_NO_PADDING,
    //                        blk, BLK, out, BLK, &olen) != PSA_SUCCESS ||
    //     olen != BLK) {
    //     return false;
    // }

    aes128_encrypt(TAG_KEY, blk, out);
    // printk("rx skey=");
    // for (int i = 0; i < 16; i++) printk("%02x", out[i]);
    // printk("\n");

    /* Step 2: AES-decrypt cipher with that session key */
    // ti_xfrm(skey, kraw);
    // psa_key_id_t sk = import_aes_key(out, PSA_KEY_USAGE_DECRYPT);
    // if (sk == PSA_KEY_ID_NULL) {
    //     return false;
    // }

    // ti_xfrm(cipher, in);
    psa_key_id_t sk = import_aes_key(out, PSA_KEY_USAGE_DECRYPT);
    psa_status_t s = psa_cipher_decrypt(sk, PSA_ALG_ECB_NO_PADDING,
                                        cipher, BLK, out, BLK, &olen);
    psa_destroy_key(sk);
    if (s != PSA_SUCCESS || olen != BLK) {
        return false;
    }

    // ti_xfrm(out, id);
    return id_plausible(out);
}

/* ── SPI packet ─────────────────────────────────────────────────── */
struct spi_packet {
    uint8_t  type;
    uint8_t  slot;
    uint8_t  id[DEVICE_ID_LEN];
    int8_t   rssi;
    uint8_t  addr_type;
    uint8_t  addr[6];
    uint8_t  batt[BATT_LEN];    /* raw bytes from the advert (was reserved[0..1]) */
    uint8_t  reserved[4];
} __packed;

BUILD_ASSERT(sizeof(struct spi_packet) == SPI_PKT_SIZE,
             "packet must match SPI_PKT_SIZE");
BUILD_ASSERT(MAX_DEVICES <= 256,
             "slot field is one byte");

static struct spi_packet tx_buf;
static uint8_t           rx_buf[SPI_PKT_SIZE];

/* ── SPI TX thread ──────────────────────────────────────────────── */
static K_SEM_DEFINE(spis_sem, 0, 1);
static volatile int spis_result;

#define SPI_TX_STACK 1024
K_THREAD_STACK_DEFINE(spi_tx_stack, SPI_TX_STACK);
static struct k_thread spi_tx_thread_data;

K_MSGQ_DEFINE(spi_msgq, sizeof(struct spi_packet), SPI_QUEUE_DEPTH, 4);

static void spis_cb(const struct device *dev,
                    int result, void *userdata)
{
    ARG_UNUSED(dev);
    ARG_UNUSED(userdata);
    spis_result = result;
    gpio_pin_set(gpio_dev, INT_PIN, 0);  /* deassert INT */
    k_sem_give(&spis_sem);
}

static void spi_tx_thread(void *a, void *b, void *c)
{
    ARG_UNUSED(a); ARG_UNUSED(b); ARG_UNUSED(c);

    struct spi_packet pkt;

    while (1) {
        k_msgq_get(&spi_msgq, &pkt, K_FOREVER);

        memcpy(&tx_buf, &pkt, sizeof(pkt));

        struct spi_buf tx_spi_buf = { .buf = &tx_buf, .len = SPI_PKT_SIZE };
        struct spi_buf rx_spi_buf = { .buf = rx_buf,  .len = SPI_PKT_SIZE };
        struct spi_buf_set tx_set = { .buffers = &tx_spi_buf, .count = 1 };
        struct spi_buf_set rx_set = { .buffers = &rx_spi_buf, .count = 1 };

        int ret = spi_transceive_cb(spis_dev, &spis_cfg,
                                    &tx_set, &rx_set,
                                    spis_cb, NULL);
        if (ret < 0) {
            printk("spi_transceive_cb failed (%d)\n", ret);
            k_sleep(K_MSEC(100));
            continue;
        }

        /* DMA armed → now tell the ESP32 */
        gpio_pin_set(gpio_dev, INT_PIN, 1);
        if (VERBOSE_LOGS) {
            printk("INT asserted slot=%u type=%02x\n", pkt.slot, pkt.type);
        }

        int sem_ret = k_sem_take(&spis_sem, K_SECONDS(5));

        if (sem_ret == -EAGAIN) {
            gpio_pin_set(gpio_dev, INT_PIN, 0);
            printk("WARN: timeout slot=%u — requeueing\n", pkt.slot);
            k_msgq_put(&spi_msgq, &pkt, K_NO_WAIT);
        } else if (spis_result < 0) {
            printk("SPIS transfer error: %d slot=%u\n",
                   spis_result, pkt.slot);
            k_msgq_put(&spi_msgq, &pkt, K_NO_WAIT);
            k_sleep(K_MSEC(50));
        } else if (VERBOSE_LOGS) {
            printk("sent type=%02x slot=%u\n", pkt.type, pkt.slot);
        }
    }
}

/* ── Transport init ─────────────────────────────────────────────── */
static int spi_transport_init(void)
{
    spis_dev = DEVICE_DT_GET(DT_NODELABEL(spi1));
    if (!device_is_ready(spis_dev)) {
        printk("SPIS device not ready\n");
        return -ENODEV;
    }

    gpio_dev = DEVICE_DT_GET(DT_NODELABEL(gpio0));
    if (!device_is_ready(gpio_dev)) {
        printk("GPIO device not ready\n");
        return -ENODEV;
    }

    int ret = gpio_pin_configure(gpio_dev, INT_PIN, GPIO_OUTPUT_INACTIVE);
    if (ret) {
        printk("GPIO configure failed: %d\n", ret);
        return ret;
    }

    printk("SPI1 slave transport ready (async signal mode)\n");
    return 0;
}

/* ── Enqueue helpers ────────────────────────────────────────────── */
static void spi_send_new(uint8_t slot, const uint8_t *id,
                         const bt_addr_le_t *addr, int8_t rssi,
                         const uint8_t batt[BATT_LEN])
{
    struct spi_packet pkt = {0};
    pkt.type = PKT_NEW;
    pkt.slot = slot;
    pkt.rssi = rssi;
    pkt.addr_type = addr->type;
    memcpy(pkt.id, id, DEVICE_ID_LEN);
    memcpy(pkt.addr, addr->a.val, sizeof(pkt.addr));
    memcpy(pkt.batt, batt, BATT_LEN);

    if (k_msgq_put(&spi_msgq, &pkt, K_NO_WAIT) != 0) {
        printk("WARN: spi queue full, NEW slot=%u dropped\n", slot);
    }
}

static void spi_send_gone(uint8_t slot, const uint8_t *id)
{
    struct spi_packet pkt = {0};
    pkt.type = PKT_GONE;
    pkt.slot = slot;
    memcpy(pkt.id, id, DEVICE_ID_LEN);

    if (k_msgq_put(&spi_msgq, &pkt, K_NO_WAIT) != 0) {
        printk("WARN: spi queue full, GONE slot=%u dropped\n", slot);
    }
}

/* ── Device table ───────────────────────────────────────────────── */
struct beacon_entry {
    uint8_t                 device_id[DEVICE_ID_LEN];
    uint32_t                last_seen_s;
    uint8_t                 slot;
    bool                    active;
} __packed;

static struct beacon_entry devices[MAX_DEVICES];
static K_MUTEX_DEFINE(dev_mutex);

static void expire_old_devices(void)
{
    uint32_t now = k_uptime_get_32() / MSEC_PER_SEC;

    k_mutex_lock(&dev_mutex, K_FOREVER);
    for (int i = 0; i < MAX_DEVICES; i++) {
        struct beacon_entry *e = &devices[i];

        if (e->active && now - e->last_seen_s >= PRESENCE_TIMEOUT_S) {
            e->active = false;
            spi_send_gone(e->slot, e->device_id);
            printk("GONE slot=%02u\n", e->slot);
        }
    }
    k_mutex_unlock(&dev_mutex);
}

static void table_init(void)
{
    for (int i = 0; i < MAX_DEVICES; i++) {
        devices[i].active = false;
        devices[i].slot   = (uint8_t)i;
        devices[i].last_seen_s = 0;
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
    bool           in_use;
    uint8_t        payload[TAG_PAYLOAD_LEN];   /* batt | random | cipher */
};

#define CRYPTO_POOL_SIZE 8
static struct crypto_work_item crypto_pool[CRYPTO_POOL_SIZE];
static K_MUTEX_DEFINE(pool_mutex);

static struct crypto_work_item *pool_alloc(void)
{
    k_mutex_lock(&pool_mutex, K_FOREVER);
    for (int i = 0; i < CRYPTO_POOL_SIZE; i++) {
        if (!crypto_pool[i].in_use) {
            crypto_pool[i].in_use = true;
            k_mutex_unlock(&pool_mutex);
            return &crypto_pool[i];
        }
    }
    k_mutex_unlock(&pool_mutex);
    return NULL;
}

static void pool_release(struct crypto_work_item *item)
{
    k_mutex_lock(&pool_mutex, K_FOREVER);
    item->in_use = false;
    k_mutex_unlock(&pool_mutex);
}

#define CRYPTO_STACK_SIZE 2560
K_THREAD_STACK_DEFINE(crypto_stack, CRYPTO_STACK_SIZE);
static struct k_work_q crypto_wq;

static void crypto_work_handler(struct k_work *work)
{
    struct crypto_work_item *item =
        CONTAINER_OF(work, struct crypto_work_item, work);

    const uint8_t *batt   = &item->payload[0];
    const uint8_t *rnd    = &item->payload[BATT_LEN];
    const uint8_t *cipher = &item->payload[BATT_LEN + RANDOM_LEN];

    uint8_t id[DEVICE_ID_LEN];

    

    if (!tag_decode(rnd, cipher, id)) {
        pool_release(item);
        return;
    }

    // printk("DECRYPTED id=%02x%02x%02x%02x%02x%02x%02x%02x"
    //        "%02x%02x%02x%02x%02x%02x%02x%02x rssi=%d batt=%04x\n",
    //        id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7],
    //        id[8], id[9], id[10], id[11], id[12], id[13], id[14], id[15],
    //        (int)item->rssi, (unsigned int)((batt[1] << 8) | batt[0]));

    k_mutex_lock(&dev_mutex, K_FOREVER);
    struct beacon_entry *e = find_or_alloc(id);
    if (!e) {
        k_mutex_unlock(&dev_mutex);
        printk("WARN: device table full\n");
        pool_release(item);
        return;
    }

    if (!e->active) {
        e->active = true;
        memcpy(e->device_id, id, DEVICE_ID_LEN);

        spi_send_new(e->slot, e->device_id, &item->addr, item->rssi, batt);
        printk("NEW  slot=%02u rssi=%d\n", e->slot, (int)item->rssi);
    }
    e->last_seen_s = k_uptime_get_32() / MSEC_PER_SEC;
    if (VERBOSE_LOGS) {
        printk("PRESENCE slot=%02u rssi=%d\n", e->slot, (int)item->rssi);
    }

    k_mutex_unlock(&dev_mutex);
    pool_release(item);
}

static void device_found(const bt_addr_le_t *addr,
                         int8_t rssi, uint8_t type,
                         struct net_buf_simple *ad)
{
    ARG_UNUSED(type);

    /* Exact-length + prefix-at-offset-0 check: cheap reject for everything
     * that isn't one of our tags. */
    if (ad->len != AD_TOTAL_LEN) return;
    if (memcmp(ad->data, AD_PREFIX, AD_PREFIX_LEN) != 0) return;

    struct crypto_work_item *item = pool_alloc();
    if (!item) {
        printk("WARN: crypto pool exhausted\n");
        return;
    }
    bt_addr_le_copy(&item->addr, addr);
    item->rssi = rssi;
    memcpy(item->payload, &ad->data[AD_PREFIX_LEN], TAG_PAYLOAD_LEN);
    if (VERBOSE_LOGS) {
        printk("#");
    }

    int ret = k_work_submit_to_queue(&crypto_wq, &item->work);
    if (ret < 0) {
        pool_release(item);
    }
}

/* ── Main ───────────────────────────────────────────────────────── */
int main(void)
{
    int err;

    for (int i = 0; i < CRYPTO_POOL_SIZE; i++) {
        k_work_init(&crypto_pool[i].work, crypto_work_handler);
        crypto_pool[i].in_use = false;
    }

    k_work_queue_start(&crypto_wq,
                       crypto_stack,
                       K_THREAD_STACK_SIZEOF(crypto_stack),
                       K_PRIO_COOP(6), NULL);
    k_thread_name_set(&crypto_wq.thread, "crypto_wq");

    table_init();

    err = spi_transport_init();
    if (err) {
        printk("SPI transport init failed: %d\n", err);
        return 1;
    }

    k_thread_create(&spi_tx_thread_data, spi_tx_stack,
                    K_THREAD_STACK_SIZEOF(spi_tx_stack),
                    spi_tx_thread, NULL, NULL, NULL,
                    K_PRIO_COOP(7), 0, K_NO_WAIT);
    k_thread_name_set(&spi_tx_thread_data, "spi_tx");

    printk("BLE Beacon Tracker (TI tag, AES-ECB) starting...\n");

    if (psa_crypto_init() != PSA_SUCCESS) {
        printk("psa_crypto_init failed\n");
        return 1;
    }
    // if (!aes_key_init()) {
    //     printk("AES key import failed\n");
    //     return 1;
    // }

    err = at2401c_init();
    if (err) {
        printk("AT2401C init failed: %d\n", err);
        return 1;
    }

    err = bt_enable(NULL);
    if (err) { printk("BT init failed (%d)\n", err); return 1; }
    printk("BT enabled\n");

    // struct bt_le_scan_param scan_param = {
    //     .type     = BT_LE_SCAN_TYPE_PASSIVE,
    //     .options  = BT_LE_SCAN_OPT_CODED,
    //     .interval = 1000,
    //     .window   = 1000,
    // };

    struct bt_le_scan_param scan_param = {
        .type = BT_LE_SCAN_TYPE_PASSIVE,
        .options = BT_LE_SCAN_OPT_CODED,
        .interval = 0x0060,
        .window = 0x0060,
        .interval_coded = 0x0060,
        .window_coded = 0x0060,
    };

    err = bt_le_scan_start(&scan_param, device_found);
    if (err) { printk("Scan start failed (%d)\n", err); return 1; }
    printk("Scanning started\n");

    while (1) {
        expire_old_devices();
        k_sleep(K_SECONDS(CLEANUP_PERIOD_S));
    }
    return 0;
}