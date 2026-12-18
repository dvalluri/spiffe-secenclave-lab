// SPDX-License-Identifier: Apache-2.0
#include "storage.h"
#include "fsl_flash.h"
#include "fsl_flash_ffr.h"
#include <stddef.h>
#include <string.h>

// Only for a board whose application leaves both of these entire sectors free.
// No address, length, erase or replacement operation is exposed to the host.
enum { FIRST = 0x001e0000, SECTOR = 8192, PAGE = 128 };
static const uint32_t addresses[COPIES] = { FIRST, FIRST + SECTOR };
static flash_config_t flash;
static status_t programmed_status;

struct page {
    uint8_t magic[8];
    uint8_t wrapped[MASTER_BYTES];
    uint8_t reserved[64];
    uint32_t crc;
    uint8_t end[4];
};
_Static_assert(sizeof(struct page) == PAGE, "record must fit one flash page");
_Static_assert(FIRST % SECTOR == 0 && FIRST + COPIES * SECTOR <= 0x001fa000,
               "unaligned sector or application storage overlap");

static void encode(struct page *page, const uint8_t *wrapped)
{
    memset(page, 0, sizeof(*page));
    memcpy(page->magic, "M4FLASH1", 8);
    memcpy(page->wrapped, wrapped, MASTER_BYTES);
    memcpy(page->end, "END!", 4);
    // IEEE CRC-32 over the first 120 bytes, stored little endian on MCX.
    uint32_t crc = UINT32_MAX;
    const uint8_t *bytes = (const uint8_t *)page;
    for (size_t i = 0; i < offsetof(struct page, crc); i++) {
        crc ^= bytes[i];
        for (unsigned bit = 0; bit < 8; bit++)
            crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0);
    }
    page->crc = ~crc;
}

static uint32_t inspect_copy(unsigned i, struct page *page)
{
    uint32_t addr = addresses[i];
    status_t whole = FLASH_VerifyErase(&flash, addr, SECTOR);
    status_t first = FLASH_VerifyErase(&flash, addr, PAGE);
    // Don't load blank flash via the CPU. Require an otherwise empty sector
    // and use the ROM read path so a torn page can report an ECC error.
    if (FLASH_VerifyErase(&flash, addr + PAGE, SECTOR - PAGE) != kStatus_Success)
        return OCCUPIED;
    if (whole == kStatus_Success && first == kStatus_Success) return EMPTY;
    if (whole != programmed_status || first != programmed_status) return UNREADABLE;
    if (FLASH_Read(&flash, addr, (uint8_t *)page, PAGE) != kStatus_Success)
        return UNREADABLE;
    struct page expected;
    encode(&expected, page->wrapped);
    return memcmp(page, &expected, PAGE) == 0 ? RECORD : OCCUPIED;
}

static uint32_t scan(struct storage_report *report, struct page pages[COPIES])
{
    memset(report, 0, sizeof(*report));
    memset(&flash, 0, sizeof(flash));
    status_t rc = FLASH_Init(&flash);
    if (rc != kStatus_Success) return rc;
    // ROM driver setup only. No provisioning data is read out or modified.
    rc = FFR_Init(&flash);
    if (rc != kStatus_Success) return rc;
    // FLASH_Init exposes one contiguous block here, even though the SDK
    // feature header describes the two physical 1 MiB banks separately.
    if (flash.PFlashBlockBase != 0 || flash.PFlashTotalSize != 0x200000 ||
        flash.PFlashBlockCount != 1 || flash.PFlashSectorSize != SECTOR ||
        flash.PFlashPageSize != PAGE) return BAD_GEOMETRY;
    flash.useAhbRead = false;
    // The live vector table is a known programmed page. This ROM returned
    // 154 there, a value missing from the SDK enum. Require a consistent
    // negative control and a successful ROM read before trusting the checks.
    programmed_status = FLASH_VerifyErase(&flash, 0, PAGE);
    if ((programmed_status != 154 && programmed_status != kStatus_FLASH_CommandFailure &&
         programmed_status != kStatus_FLASH_CompareError) ||
        FLASH_VerifyErase(&flash, 0, SECTOR) != programmed_status) return BAD_GEOMETRY;
    uint32_t vectors[PAGE / sizeof(uint32_t)];
    rc = FLASH_Read(&flash, 0, (uint8_t *)vectors, PAGE);
    if (rc != kStatus_Success) return rc;
    if (!(vectors[1] & 1) || vectors[1] < 0x400 || vectors[1] >= flash.PFlashTotalSize)
        return BAD_GEOMETRY;
    for (unsigned i = 0; i < COPIES; i++)
        report->copies[i] = inspect_copy(i, &pages[i]);
    if (report->copies[0] == RECORD && report->copies[1] == RECORD &&
        memcmp(&pages[0], &pages[1], PAGE) != 0)
        report->copies[0] = report->copies[1] = CONFLICT;
    return STORAGE_OK;
}

uint32_t storage_inspect(struct storage_report *report)
{
    struct page pages[COPIES];
    return scan(report, pages);
}

uint32_t storage_restore(struct storage_report *report, uint8_t wrapped[MASTER_BYTES])
{
    struct page pages[COPIES];
    uint32_t rc = scan(report, pages);
    if (rc != STORAGE_OK) return rc;
    for (unsigned i = 0; i < COPIES; i++) {
        if (report->copies[i] == CONFLICT) return DIFFERENT_RECORD;
        if (report->copies[i] == RECORD) {
            memcpy(wrapped, pages[i].wrapped, MASTER_BYTES);
            return STORAGE_OK;
        }
    }
    return NO_RECORD;
}

uint32_t storage_save(struct storage_report *report, const uint8_t wrapped[MASTER_BYTES])
{
    struct page pages[COPIES], wanted;
    uint32_t rc = scan(report, pages);
    if (rc != STORAGE_OK) return rc;
    encode(&wanted, wrapped);
    // Check BOTH sectors before making the first change. Only a matching copy
    // plus a fully blank peer may be completed after a power interruption.
    for (unsigned i = 0; i < COPIES; i++) {
        if (report->copies[i] == EMPTY) continue;
        if (report->copies[i] != RECORD) return NOT_BLANK;
        if (memcmp(&pages[i], &wanted, PAGE) != 0) return DIFFERENT_RECORD;
    }
    for (unsigned i = 0; i < COPIES; i++) {
        if (report->copies[i] == RECORD) continue;
        if (FLASH_VerifyErase(&flash, addresses[i], SECTOR) != kStatus_Success)
            return NOT_BLANK;
        if (FLASH_Program(&flash, addresses[i], (uint8_t *)&wanted, PAGE) != kStatus_Success)
            return WRITE_FAILED;
        SYSCON->NVM_CTRL |= SYSCON_NVM_CTRL_CLR_FLASH_CACHE_MASK;
        SYSCON->NVM_CTRL &= ~SYSCON_NVM_CTRL_CLR_FLASH_CACHE_MASK;
        __DSB();
        __ISB();
        report->copies[i] = inspect_copy(i, &pages[i]);
        if (report->copies[i] != RECORD || memcmp(&pages[i], &wanted, PAGE) != 0)
            return READBACK_FAILED;
        report->programmed |= 1u << i;
    }
    return STORAGE_OK;
}
