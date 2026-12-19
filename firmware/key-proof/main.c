// SPDX-License-Identifier: Apache-2.0
#include "fsl_device_registers.h"
#include "mcux_els.h"
#include "storage.h"
#include <mcuxClEls.h>
#include <mcuxClCore_FunctionIdentifiers.h>
#include <mcuxCsslFlowProtection.h>
#include <stddef.h>
#include <string.h>

// One transaction per reset. Only the encrypted blob, digests, public keys
// and signatures cross the probe. All ELS DMA buffers are word-aligned.
enum { READY = 0x52445931, GO = 0x474f3031, DONE = 0x444f4e31 };
enum {
    CREATE = 1, RESTORE = 2, FLASH_STATUS = 3, VERIFY_FLASH = 4,
    STORE = 0x57524954, SIGN_1 = 0x53494731, SIGN_2 = 0x53494732
};
enum { DEVICE = 0, WRAPPING = 8, MASTER = 10, WORK = 12 };

struct proof {
    uint8_t public_key[MCUXCLELS_ECC_PUBLICKEY_SIZE];
    uint8_t signature[MCUXCLELS_ECC_SIGNATURE_SIZE];
};

struct proof_mailbox {
    volatile uint32_t state;
    uint32_t error_line;
    uint32_t error_code;
    uint32_t command;
    uint8_t wrapped[MCUXCLELS_RFC3394_CONTAINER_SIZE_256];
    uint8_t digest[2][32];
    uint8_t expected[2][MCUXCLELS_ECC_PUBLICKEY_SIZE];
    struct proof results[2];
    struct storage_report storage;
} mailbox;
_Static_assert(sizeof(mailbox.wrapped) == MASTER_BYTES, "wrong ELS container size");
_Static_assert(sizeof(mailbox) == 524 && offsetof(struct proof_mailbox, results) == 256,
               "incompatible probe protocol");

static bool fail(uint32_t line, uint32_t code)
{
    if (!mailbox.error_line) {
        mailbox.error_line = line;
        mailbox.error_code = code;
    }
    return false;
}

// Check both the SDK flow-protection token and the ELS result. Never start a
// second command until the first has completed successfully.
#define CHECK(fn, expected, ...) do {                                      \
    MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(result, token, fn(__VA_ARGS__));       \
    if (token != MCUX_CSSL_FP_FUNCTION_CALLED(fn))                         \
        return fail(__LINE__, MCUXCLELS_STATUS_SW_FAULT);                  \
    if (result != (expected)) return fail(__LINE__, result);               \
    MCUX_CSSL_FP_FUNCTION_CALL_END();                                      \
} while (0)

#define RUN(fn, ...) do {                                                  \
    CHECK(fn, MCUXCLELS_STATUS_OK_WAIT, __VA_ARGS__);                      \
    CHECK(mcuxClEls_LimitedWaitForOperation, MCUXCLELS_STATUS_OK,          \
          0x00100000u, MCUXCLELS_ERROR_FLAGS_CLEAR);                       \
} while (0)

static bool properties(unsigned slot, mcuxClEls_KeyProp_t *prop)
{
    CHECK(mcuxClEls_GetKeyProperties, MCUXCLELS_STATUS_OK, slot, prop);
    return true;
}

static bool reserve_slots(void)
{
    mcuxClEls_KeyProp_t p;
    if (!properties(DEVICE, &p)) return false;
    if (!p.bits.kactv || !p.bits.duk || !p.bits.uckdf || p.bits.ukgsrc)
        return fail(__LINE__, p.word.value);
    for (unsigned slot = WRAPPING; slot < WORK + 2; slot++) {
        if (!properties(slot, &p)) return false;
        if (p.bits.kactv || !p.bits.fgp || p.bits.fhwo)
            return fail(__LINE__, slot);
    }
    return true;
}

static bool release(unsigned slot)
{
    mcuxClEls_KeyProp_t p;
    if (!properties(slot, &p)) return false;
    if (p.bits.kactv) {
        RUN(mcuxClEls_KeyDelete_Async, slot);
    }
    for (unsigned i = slot; i < slot + 2; i++) {
        if (!properties(i, &p)) return false;
        if (p.bits.kactv) return fail(__LINE__, i);
    }
    return true;
}

static mcuxClEls_KeyProp_t key_type(uint32_t usage)
{
    mcuxClEls_KeyProp_t p = {0};
    p.word.value = MCUXCLELS_KEYPROPERTY_VALUE_KEY_SIZE_256 |
                   MCUXCLELS_KEYPROPERTY_VALUE_PRIVILEGED | usage;
    return p;
}

// The SDK's opaque PSA driver uses two ephemeral ELS key pairs to obtain
// fresh key material without returning the shared secret to the CPU.
static bool create_master(void)
{
    _Alignas(4) uint8_t first[64], second[64];
    mcuxClEls_EccKeyGenOption_t gen = {0};
    gen.bits.kgsrc = MCUXCLELS_ECC_OUTPUTKEY_RANDOM;
    gen.bits.kgtypedh = MCUXCLELS_ECC_OUTPUTKEY_KEYEXCHANGE;
    RUN(mcuxClEls_EccKeyGen_Async, gen, 0, WORK, key_type(0), NULL, first);
    if (!release(WORK)) return false;
    RUN(mcuxClEls_EccKeyGen_Async, gen, 0, WORK, key_type(0), NULL, second);
    if (memcmp(first, second, sizeof(first)) == 0) return fail(__LINE__, 0);
    RUN(mcuxClEls_EccKeyExchange_Async, WORK, first, MASTER,
        key_type(MCUXCLELS_KEYPROPERTY_VALUE_CKDF | MCUXCLELS_KEYPROPERTY_VALUE_WRPOK));
    if (!release(WORK)) return false;
    RUN(mcuxClEls_KeyExport_Async, WRAPPING, MASTER, mailbox.wrapped);
    return release(MASTER);
}

static bool sign_generation(unsigned i)
{
    // 12-byte SP800-108 derivation data. This proof tests generations 1 and 2.
    _Alignas(4) uint8_t context[12] = "lab-sign";
    context[11] = (uint8_t)(i + 1);
    RUN(mcuxClEls_Ckdf_Sp800108_Async, MASTER, WORK,
        key_type(MCUXCLELS_KEYPROPERTY_VALUE_KGSRC), context);

    mcuxClEls_KeyProp_t seed;
    if (!properties(WORK, &seed)) return false;
    if (!seed.bits.kactv || !seed.bits.ukgsrc || seed.bits.wrpok)
        return fail(__LINE__, seed.word.value);

    mcuxClEls_EccKeyGenOption_t gen = {0};
    gen.bits.kgsrc = MCUXCLELS_ECC_OUTPUTKEY_DETERMINISTIC;
    gen.bits.kgtypedh = MCUXCLELS_ECC_OUTPUTKEY_SIGN;
    RUN(mcuxClEls_EccKeyGen_Async, gen, 0, WORK, seed, NULL, mailbox.results[i].public_key);
    // Check the caller's pin before signing a supplied digest or storing a master.
    if ((mailbox.command == SIGN_1 || mailbox.command == SIGN_2 || mailbox.command == STORE) &&
        memcmp(mailbox.expected[i], mailbox.results[i].public_key, sizeof(mailbox.expected[i])) != 0)
        return fail(__LINE__, 0xf106);
    mcuxClEls_EccSignOption_t sign = {0};
    sign.bits.echashchl = MCUXCLELS_ECC_HASHED;
    RUN(mcuxClEls_EccSign_Async, sign, WORK, mailbox.digest[i], NULL, 0, mailbox.results[i].signature);
    return release(WORK);
}

static bool prove(uint8_t *wrapped)
{
    // Distinct from the SDK provisioning labels. Never export the wrapping key.
    static const _Alignas(4) uint8_t label[12] = "lab-wrap-v1";
    RUN(mcuxClEls_Ckdf_Sp800108_Async, DEVICE, WRAPPING,
        key_type(MCUXCLELS_KEYPROPERTY_VALUE_KWK), label);
    if (mailbox.command == CREATE && !create_master()) return false;

    // Even the first signature must use the re-imported master.
    mcuxClEls_KeyImportOption_t import = {0};
    import.bits.kfmt = MCUXCLELS_KEYIMPORT_KFMT_RFC3394;
    RUN(mcuxClEls_KeyImport_Async, import, wrapped, MASTER_BYTES, WRAPPING, MASTER);
    if (!release(WRAPPING)) return false;
    mcuxClEls_KeyProp_t p;
    if (!properties(MASTER, &p)) return false;
    if (!p.bits.kactv || !p.bits.uckdf || !p.bits.ksize || !p.bits.upprot_priv || p.bits.upprot_sec)
        return fail(__LINE__, p.word.value);
    if (mailbox.command == SIGN_1) return sign_generation(0);
    if (mailbox.command == SIGN_2) return sign_generation(1);
    return sign_generation(0) && sign_generation(1);
}

// The flash app has already initialized clocks. Override the SDK's weak
// SystemInit rather than reconfiguring clocks and fault monitors a second time.
void SystemInit(void)
{
    SCB->CPACR |= (0xFu << 20);
    __DSB();
    __ISB();
}

static void transaction(void)
{
    // A flash restore never takes a wrapped master from the host or puts
    // one in the reply. Only STORE can reach the program operation below.
    _Alignas(4) uint8_t local[MASTER_BYTES] = {0};
    uint8_t *wrapped = mailbox.wrapped;
    const uint32_t command = mailbox.command;
    uint32_t rc;
    if (command == FLASH_STATUS) {
        rc = storage_inspect(&mailbox.storage);
        if (rc) fail(__LINE__, rc);
        return;
    }
    if (command == VERIFY_FLASH || command == SIGN_1 || command == SIGN_2) {
        if (memcmp(wrapped, local, MASTER_BYTES) != 0) {
            fail(__LINE__, 0);
            return;
        }
        rc = storage_restore(&mailbox.storage, local);
        if (rc) {
            fail(__LINE__, rc);
            return;
        }
        wrapped = local;
    } else if (command != CREATE && command != RESTORE && command != STORE) {
        fail(__LINE__, 0);
        return;
    }
    if (ELS_PowerDownWakeupInit(ELS) != kStatus_Success) {
        fail(__LINE__, 0);
    } else if (reserve_slots()) {
        bool ok = prove(wrapped);
        // Attempt every cleanup, keeping the first failure for diagnostics.
        release(WORK);
        release(MASTER);
        release(WRAPPING);
        if (!ok || mailbox.error_line || command != STORE) return;
        rc = storage_save(&mailbox.storage, wrapped);
        if (rc) fail(__LINE__, rc);
    }
}

int main(void)
{
    mailbox.state = READY;
    while (mailbox.state != GO) {}
    __DMB();
    transaction();
    __DMB();
    mailbox.state = DONE;
    for (;;) __WFI();
}
