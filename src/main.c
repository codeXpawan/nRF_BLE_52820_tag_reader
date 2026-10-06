/*
 * ble_beacon_tracker.c — nRF52840 (NCS v3.2.1)
 * EAX implementation verified against PyCryptodome AES.MODE_EAX
 * and Arduino EAX<AES128> library.
 */

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/kernel.h>
#include <psa/crypto.h>
#include <string.h>
#include <zephyr/drivers/spi.h>
// #include <zephyr/drivers/gpio.h>
#include <zephyr/sys/printk.h>
#include <hal/nrf_gpio.h>
#include <zephyr/init.h>
// #include <bluetooth/hci.h>
// #include <mpsl_radio_notification.h>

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

/* ── SPI slave config ───────────────────────────────────────────── */
/*
 * NCS v3.2.1: spi_transceive_signal() is the correct async API.
 * Config must have SPI_OP_MODE_SLAVE — frequency is ignored by SPIS.
 * NULL config in spi_transceive() does NOT work reliably; always
 * pass an explicit config struct.
 */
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

static int __attribute__((unused)) at2401c_set_tx(void)
{
#if HAS_AT2401C
    int ret = gpio_pin_set_dt(&at2401c_rxen, 0);
    if (ret) return ret;
    return gpio_pin_set_dt(&at2401c_txen, 1);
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

// static K_SEM_DEFINE(radio_idle_sem, 0, 1);

// /* Fires in interrupt context — RADIO just went idle */
// static void radio_notification_cb(void *context)
// {
//     ARG_UNUSED(context);
//     k_sem_give(&radio_idle_sem);
// }

// static int init_radio_notification(void)
// {
//     /* MPSL_RADIO_NOTIFICATION_TYPE_INT_ON_INACTIVE fires
//      * when RADIO finishes an event and goes idle          */
//     int err = mpsl_radio_notification_cfg_set(
//         MPSL_RADIO_NOTIFICATION_TYPE_INT_ON_INACTIVE,
//         MPSL_RADIO_NOTIFICATION_DISTANCE_800US,  /* 800µs after radio idle */
//         radio_notification_cb,
//         NULL
//     );
//     if (err) {
//         printk("radio notification cfg failed: %d\n", err);
//         return err;
//     }
//     printk("Radio notification ready\n");
//     return 0;
// }

/* ── Constants ──────────────────────────────────────────────────── */
#define BLK                 16
#define MAX_DEVICES         200
#define PRESENCE_TIMEOUT_S  90
#define CLEANUP_PERIOD_S    1
#define SPI_PKT_SIZE        32
#define SPI_QUEUE_DEPTH     16
#define VERBOSE_LOGS        0

static const uint8_t AD_PREFIX[] = {
    0x05, 0x09, 0x52, 0x45, 0x50, 0x4c, 0x17, 0xff, 0x05, 0x05
};
#define AD_PREFIX_LEN       sizeof(AD_PREFIX)
#define EAX_PAYLOAD_LEN     20
#define PLAINTEXT_LEN       16
#define DEVICE_ID_LEN       16

#define PKT_NEW       0x01
#define PKT_GONE      0x02

static const uint8_t AES_KEY[16] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
};
static const uint8_t NONCE_COUNTER[4] = {0x12, 0x21, 0x12, 0x21};
static psa_key_id_t aes_key_id;

static bool aes_key_init(void)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr,        PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr,        128);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attr,   PSA_ALG_ECB_NO_PADDING);

    return psa_import_key(&attr, AES_KEY, sizeof(AES_KEY),
                          &aes_key_id) == PSA_SUCCESS;
}

/* ── Raw AES-ECB single block ───────────────────────────────────── */
static bool aes_ecb_block(const uint8_t in[BLK], uint8_t out[BLK])
{
    psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
    psa_status_t s = psa_cipher_encrypt_setup(&op, aes_key_id,
                                               PSA_ALG_ECB_NO_PADDING);
    if (s != PSA_SUCCESS) return false;

    size_t out_len = 0, fin_len = 0;
    s = psa_cipher_update(&op, in, BLK, out, BLK, &out_len);
    if (s != PSA_SUCCESS) {
        psa_cipher_abort(&op);
        return false;
    }
    s = psa_cipher_finish(&op, out + out_len, BLK - out_len, &fin_len);
    return (s == PSA_SUCCESS);
}

/* ── CMAC (manual, from raw AES-ECB) ───────────────────────────── */
static bool cmac_raw(const uint8_t *data, size_t data_len,
                     uint8_t out[BLK])
{
    uint8_t L[BLK] = {0};
    if (!aes_ecb_block(L, L)) return false;

    uint8_t K1[BLK];
    uint8_t carry = 0;
    for (int i = BLK - 1; i >= 0; i--) {
        K1[i] = (L[i] << 1) | carry;
        carry  = (L[i] >> 7) & 1;
    }
    if (carry) K1[BLK - 1] ^= 0x87;

    uint8_t K2[BLK];
    carry = 0;
    for (int i = BLK - 1; i >= 0; i--) {
        K2[i] = (K1[i] << 1) | carry;
        carry  = (K1[i] >> 7) & 1;
    }
    if (carry) K2[BLK - 1] ^= 0x87;

    uint8_t acc[BLK] = {0};

    if (data_len == 0) {
        uint8_t pad[BLK] = {0x80, 0};
        for (int i = 0; i < BLK; i++) acc[i] = pad[i] ^ K2[i];
        return aes_ecb_block(acc, out);
    }

    size_t full_blocks = data_len / BLK;
    size_t rem         = data_len % BLK;
    size_t last_full   = (rem == 0) ? full_blocks - 1 : full_blocks;

    for (size_t b = 0; b < last_full; b++) {
        for (int i = 0; i < BLK; i++) acc[i] ^= data[b * BLK + i];
        if (!aes_ecb_block(acc, acc)) return false;
    }

    uint8_t last[BLK] = {0};
    if (rem == 0) {
        memcpy(last, &data[last_full * BLK], BLK);
        for (int i = 0; i < BLK; i++) last[i] ^= K1[i];
    } else {
        memcpy(last, &data[last_full * BLK], rem);
        last[rem] = 0x80;
        for (int i = 0; i < BLK; i++) last[i] ^= K2[i];
    }

    for (int i = 0; i < BLK; i++) acc[i] ^= last[i];
    return aes_ecb_block(acc, out);
}

static bool omac_t(uint8_t t,
                   const uint8_t *data, size_t data_len,
                   uint8_t out[BLK])
{
    uint8_t buf[BLK + EAX_PAYLOAD_LEN];
    size_t total = BLK + data_len;

    if (data_len > EAX_PAYLOAD_LEN) {
        return false;
    }

    memset(buf, 0, BLK);
    buf[BLK - 1] = t;
    if (data && data_len > 0) {
        memcpy(buf + BLK, data, data_len);
    }

    bool ok = cmac_raw(buf, total, out);
    return ok;
}

static bool aes_ctr_run(const uint8_t nonce_block[BLK],
                         const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t ctr[BLK];
    memcpy(ctr, nonce_block, BLK);

    size_t pos = 0;
    while (pos < len) {
        uint8_t ks[BLK];
        if (!aes_ecb_block(ctr, ks)) return false;

        size_t chunk = MIN(len - pos, (size_t)BLK);
        for (size_t i = 0; i < chunk; i++) {
            out[pos + i] = in[pos + i] ^ ks[i];
        }
        pos += chunk;

        for (int i = BLK - 1; i >= 0; i--) {
            if (++ctr[i]) break;
        }
    }
    return true;
}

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

    if (tag[0] != tag_in[0] || tag[1] != tag_in[1]) {
        return false;
    }

    return aes_ctr_run(N, ciphertext, plaintext, PLAINTEXT_LEN);
}

/* ── SPI packet ─────────────────────────────────────────────────── */
struct spi_packet {
    uint8_t  type;
    uint8_t  slot;
    uint8_t  id[DEVICE_ID_LEN];
    int8_t   rssi;
    uint8_t  addr_type;
    uint8_t  addr[6];
    uint8_t  reserved[6];
} __packed;

BUILD_ASSERT(sizeof(struct spi_packet) == SPI_PKT_SIZE,
             "packet must match SPI_PKT_SIZE");
BUILD_ASSERT(MAX_DEVICES <= 256,
             "slot field is one byte");

static struct spi_packet tx_buf;
static uint8_t           rx_buf[SPI_PKT_SIZE];

/* ── SPI TX thread ──────────────────────────────────────────────── */
/* Semaphore — released by callback when transfer completes */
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
        /* 1. Wait for event from crypto handler */
        k_msgq_get(&spi_msgq, &pkt, K_FOREVER);

        /* 2. Copy into TX buffer */
        memcpy(&tx_buf, &pkt, sizeof(pkt));

        /* 3. Set up SPI buffers */
        struct spi_buf tx_spi_buf = {
            .buf = &tx_buf,
            .len = SPI_PKT_SIZE
        };
        struct spi_buf rx_spi_buf = {
            .buf = rx_buf,
            .len = SPI_PKT_SIZE
        };
        struct spi_buf_set tx_set = { .buffers = &tx_spi_buf, .count = 1 };
        struct spi_buf_set rx_set = { .buffers = &rx_spi_buf, .count = 1 };

        // k_sem_take(&radio_idle_sem, K_FOREVER);

        /*
         * 4. Arm SPIS DMA — spi_transceive_cb() loads tx_buf into
         *    the peripheral's shift register and returns immediately.
         *    The callback fires when ESP32 completes the transfer.
         */
        int ret = spi_transceive_cb(spis_dev, &spis_cfg,
                                    &tx_set, &rx_set,
                                    spis_cb, NULL);
        if (ret < 0) {
            printk("spi_transceive_cb failed (%d)\n", ret);
            k_sleep(K_MSEC(100));
            continue;
        }

        /*
         * 5. NOW assert INT — DMA is armed so MISO is driven.
         *    ESP32 sees rising edge, pulls CS LOW, clocks SPI_PKT_SIZE bytes.
         *    Callback fires → lowers INT → gives semaphore.
         */
        gpio_pin_set(gpio_dev, INT_PIN, 1);
        if (VERBOSE_LOGS) {
            printk("INT asserted slot=%u type=%02x\n",
                   pkt.slot, pkt.type);
        }

        /*
         * 6. Block until callback signals completion.
         *    5 second timeout guards against ESP32 crash.
         */
        int sem_ret = k_sem_take(&spis_sem, K_SECONDS(5));

        if (sem_ret == -EAGAIN) {
            /* Timeout — ESP32 never responded */
            gpio_pin_set(gpio_dev, INT_PIN, 0);
            printk("WARN: timeout slot=%u — requeueing\n", pkt.slot);
            k_msgq_put(&spi_msgq, &pkt, K_NO_WAIT);
        } else if (spis_result < 0) {
            printk("SPIS transfer error: %d slot=%u\n",
                   spis_result, pkt.slot);
            k_msgq_put(&spi_msgq, &pkt, K_NO_WAIT);
            k_sleep(K_MSEC(50));
        } else {
            if (VERBOSE_LOGS) {
                printk("sent type=%02x slot=%u\n",
                       pkt.type, pkt.slot);
            }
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

    /* INT pin — output, start LOW (inactive) */
    int ret = gpio_pin_configure(gpio_dev, INT_PIN,
                                 GPIO_OUTPUT_INACTIVE);
    if (ret) {
        printk("GPIO configure failed: %d\n", ret);
        return ret;
    }

    printk("SPI1 slave transport ready (async signal mode)\n");
    return 0;
}

/* ── Enqueue helpers ────────────────────────────────────────────── */
static void spi_send_new(uint8_t slot, const uint8_t *id,
                         const bt_addr_le_t *addr, int8_t rssi)
{
    struct spi_packet pkt = {0};
    pkt.type = PKT_NEW;
    pkt.slot = slot;
    pkt.rssi = rssi;
    pkt.addr_type = addr->type;
    memcpy(pkt.id, id, DEVICE_ID_LEN);
    memcpy(pkt.addr, addr->a.val, sizeof(pkt.addr));

    k_msgq_put(&spi_msgq, &pkt, K_NO_WAIT);
}

static void spi_send_gone(uint8_t slot, const uint8_t *id)
{
    struct spi_packet pkt = {0};
    pkt.type = PKT_GONE;
    pkt.slot = slot;
    memcpy(pkt.id, id, DEVICE_ID_LEN);

    k_msgq_put(&spi_msgq, &pkt, K_NO_WAIT);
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
    uint8_t        eax_payload[EAX_PAYLOAD_LEN];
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

    const uint8_t *salt       = &item->eax_payload[0];
    const uint8_t *ciphertext = &item->eax_payload[2];
    const uint8_t *tag        = &item->eax_payload[18];

    uint8_t plaintext[PLAINTEXT_LEN];

    if (!eax_decrypt(salt, ciphertext, tag, plaintext)) {
        pool_release(item);
        return;
    }

    k_mutex_lock(&dev_mutex, K_FOREVER);
    struct beacon_entry *e = find_or_alloc(plaintext);
    if (!e) {
        k_mutex_unlock(&dev_mutex);
        printk("WARN: device table full\n");
        pool_release(item);
        return;
    }

    if (!e->active) {
        e->active = true;
        memcpy(e->device_id, plaintext, DEVICE_ID_LEN);

        spi_send_new(e->slot, e->device_id, &item->addr, item->rssi);
        printk("NEW  slot=%02u rssi=%d\n",
               e->slot, (int)item->rssi);
    }
    e->last_seen_s = k_uptime_get_32() / MSEC_PER_SEC;
    if (VERBOSE_LOGS) {
        printk("PRESENCE slot=%02u rssi=%d\n",
               e->slot, (int)item->rssi);
    }

    k_mutex_unlock(&dev_mutex);
    pool_release(item);
}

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
    printk("#");
    memcpy(item->eax_payload, payload, EAX_PAYLOAD_LEN);
    int ret = k_work_submit_to_queue(&crypto_wq, &item->work);
    if (ret < 0) {
        pool_release(item);
    }
}

/* ── Main ───────────────────────────────────────────────────────── */
int main(void)
{
    int err;
    printk("BLE Beacon Tracker (EAX) starting...\n");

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

    printk("BLE Beacon Tracker (EAX) starting...\n");

    if (psa_crypto_init() != PSA_SUCCESS) {
        printk("psa_crypto_init failed\n");
        return 1;
    }
    if (!aes_key_init()) {
        printk("AES key import failed\n");
        return 1;
    }

    err = at2401c_init();
    if (err) {
        printk("AT2401C init failed: %d\n", err);
        return 1;
    }

    err = bt_enable(NULL);
    if (err) { printk("BT init failed (%d)\n", err); return 1; }
    printk("BT enabled\n");

    // init_radio_notification();  

    struct bt_le_scan_param scan_param = {
        .type     = BT_LE_SCAN_TYPE_PASSIVE,
        .options  = BT_LE_SCAN_OPT_FILTER_DUPLICATE,
        .interval = 1000,
        .window   = 1000,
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
