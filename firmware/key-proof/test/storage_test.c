// SPDX-License-Identifier: Apache-2.0
#include "fsl_flash.h"
#include "../storage.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

enum { BASE = 0x1e0000, SIZE = 8192, PAGE = 128 };
struct test_syscon test_syscon;
static uint8_t sectors[2][SIZE], original[PAGE], alternate[PAGE];
static const uint8_t master[MASTER_BYTES] = { 1 }, other[MASTER_BYTES] = { 2 };
static struct storage_report report;
static flash_config_t geometry;
static unsigned writes, checks;
static int fail_read, fail_write, corrupt_write, occupy_before_write;
static status_t control_page, control_sector, first_check, init_result;
static bool invalid_vectors;

static void reset(void)
{
    memset(sectors, 0xff, sizeof(sectors));
    geometry = (flash_config_t){ 0, 0x200000, 1, PAGE, SIZE, true };
    writes = checks = 0;
    fail_read = fail_write = corrupt_write = occupy_before_write = -1;
    control_page = control_sector = 154;
    first_check = init_result = kStatus_Success;
    invalid_vectors = false;
}

status_t FLASH_Init(flash_config_t *flash)
{
    *flash = geometry;
    return kStatus_Success;
}

status_t FFR_Init(flash_config_t *flash)
{
    assert(flash->PFlashPageSize == geometry.PFlashPageSize);
    return init_result;
}

static unsigned index_of(uint32_t addr)
{
    assert(addr == BASE || addr == BASE + SIZE);
    return (addr - BASE) / SIZE;
}

status_t FLASH_VerifyErase(flash_config_t *flash, uint32_t addr, uint32_t size)
{
    assert(!flash->useAhbRead);
    if (addr == 0 && size == PAGE) return control_page;
    if (addr == 0 && size == SIZE) return control_sector;
    unsigned offset = addr % SIZE, i = index_of(addr - offset);
    assert((offset == 0 && (size == PAGE || size == SIZE)) ||
           (offset == PAGE && size == SIZE - PAGE));
    if (size == SIZE && ++checks > 2 && (int)i == occupy_before_write)
        sectors[i][SIZE - 1] = 0;
    if (size == PAGE && first_check != kStatus_Success) return first_check;
    for (unsigned j = offset; j < offset + size; j++)
        if (sectors[i][j] != 0xff) return 154;
    return kStatus_Success;
}

status_t FLASH_Read(flash_config_t *flash, uint32_t addr, uint8_t *dst, uint32_t size)
{
    assert(!flash->useAhbRead && size == PAGE);
    if (addr == 0) {
        uint32_t vectors[PAGE / 4] = { 0x2004e000, 0x47d };
        if (invalid_vectors) vectors[1] = 0;
        memcpy(dst, vectors, PAGE);
        return kStatus_Success;
    }
    unsigned i = index_of(addr);
    assert(FLASH_VerifyErase(flash, addr, PAGE) != kStatus_Success);
    if ((int)i == fail_read) return kStatus_FLASH_CommandFailure;
    memcpy(dst, sectors[i], size);
    return kStatus_Success;
}

status_t FLASH_Program(flash_config_t *flash, uint32_t addr, uint8_t *src, uint32_t size)
{
    unsigned i = index_of(addr);
    assert(size == PAGE && FLASH_VerifyErase(flash, addr, SIZE) == kStatus_Success);
    writes++;
    if ((int)i == fail_write) return kStatus_FLASH_CommandFailure;
    memcpy(sectors[i], src, size);
    if ((int)i == corrupt_write) sectors[i][17] ^= 1;
    return kStatus_Success;
}

static void recover(void)
{
    uint8_t got[MASTER_BYTES] = {0};
    unsigned before = writes;
    assert(storage_restore(&report, got) == STORAGE_OK);
    assert(memcmp(master, got, sizeof(got)) == 0);
    assert(writes == before && !report.programmed);
}

static void test_lifecycle(void)
{
    uint8_t got[MASTER_BYTES];
    reset();
    assert(storage_inspect(&report) == STORAGE_OK);
    assert(report.copies[0] == EMPTY && report.copies[1] == EMPTY);
    assert(storage_restore(&report, got) == NO_RECORD && writes == 0);
    assert(storage_save(&report, master) == STORAGE_OK && report.programmed == 3);
    assert(writes == 2 && !memcmp(sectors[0], sectors[1], SIZE));
    assert(!memcmp(sectors[0], "M4FLASH1", 8) && !memcmp(sectors[0] + 8, master, MASTER_BYTES));
    // Independent IEEE CRC-32 test vector for this record (Python binascii.crc32).
    assert(!memcmp(sectors[0] + 120, "\x2d\x28\x55\x84" "END!", 8));
    memcpy(original, sectors[0], PAGE);
    recover();
    assert(storage_save(&report, master) == STORAGE_OK && !report.programmed);
    assert(storage_save(&report, other) == DIFFERENT_RECORD && writes == 2);
    reset();
    assert(storage_save(&report, other) == STORAGE_OK);
    memcpy(alternate, sectors[1], PAGE);
    memcpy(sectors[0], original, PAGE);
    assert(storage_restore(&report, got) == DIFFERENT_RECORD);
    assert(report.copies[0] == CONFLICT && report.copies[1] == CONFLICT);
    assert(storage_save(&report, master) != STORAGE_OK && writes == 2);
}

static void test_interruptions(void)
{
    uint8_t got[MASTER_BYTES];
    for (int i = 0; i < 2; i++) {
        reset();
        memcpy(sectors[i], original, PAGE);
        recover();
        assert(storage_save(&report, master) == STORAGE_OK && writes == 1);
        assert(report.programmed == (1u << (1 - i)));
        for (unsigned n = 1; n < PAGE; n++) {
            reset();
            memcpy(sectors[i], original, n);
            assert(storage_restore(&report, got) == NO_RECORD);
            assert(storage_save(&report, master) == NOT_BLANK && writes == 0);
            memcpy(sectors[1 - i], original, PAGE);
            recover();
            assert(report.copies[i] == OCCUPIED);
            assert(storage_save(&report, master) == NOT_BLANK && writes == 0);
        }
        for (unsigned bit = 0; bit < PAGE * 8; bit++) {
            reset();
            memcpy(sectors[i], original, PAGE);
            sectors[i][bit / 8] ^= 1u << (bit % 8);
            assert(storage_restore(&report, got) == NO_RECORD);
            assert(storage_save(&report, master) == NOT_BLANK && writes == 0);
        }
    }
}

static void test_preflight(void)
{
    reset();
    uint32_t *fields[] = { &geometry.PFlashBlockBase, &geometry.PFlashTotalSize,
                          &geometry.PFlashBlockCount, &geometry.PFlashPageSize,
                          &geometry.PFlashSectorSize };
    for (unsigned i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        (*fields[i])++;
        assert(storage_save(&report, master) == BAD_GEOMETRY && !checks && !writes);
        reset();
    }
    init_result = 99;
    assert(storage_save(&report, master) == 99 && !checks && !writes);
    reset();
    control_page = control_sector = kStatus_Success;
    assert(storage_save(&report, master) == BAD_GEOMETRY && !checks && !writes);
    reset();
    control_sector = kStatus_Success;
    assert(storage_save(&report, master) == BAD_GEOMETRY && !checks && !writes);
    reset();
    invalid_vectors = true;
    assert(storage_save(&report, master) == BAD_GEOMETRY && !checks && !writes);
    reset();
    first_check = 99;
    assert(storage_save(&report, master) == NOT_BLANK && !writes);
}

static void test_fail_closed(void)
{
    for (int i = 0; i < 2; i++) {
        reset();
        sectors[i][SIZE - 1] = 0;
        assert(storage_save(&report, master) == NOT_BLANK && !writes);
        memcpy(sectors[i], original, PAGE); // Even if page zero looks valid.
        assert(storage_save(&report, master) == NOT_BLANK && !writes);
        reset();
        memcpy(sectors[i], alternate, PAGE);
        assert(storage_save(&report, master) == DIFFERENT_RECORD && !writes);
        reset();
        memcpy(sectors[i], original, PAGE);
        fail_read = i;
        assert(storage_save(&report, master) == NOT_BLANK && !writes);
        memcpy(sectors[1 - i], original, PAGE);
        recover();
        assert(report.copies[i] == UNREADABLE);
        reset();
        occupy_before_write = i;
        assert(storage_save(&report, master) == NOT_BLANK && writes == (unsigned)i);
        reset();
        fail_write = i;
        assert(storage_save(&report, master) == WRITE_FAILED && writes == (unsigned)i + 1);
        if (i == 1) recover();
        reset();
        corrupt_write = i;
        assert(storage_save(&report, master) == READBACK_FAILED && writes == (unsigned)i + 1);
        if (i == 1) recover();
    }
}

int main(void)
{
    test_lifecycle();
    test_interruptions();
    test_preflight();
    test_fail_closed();
    puts("PASS  Flash layout, recovery, interrupted writes, corruption and refusal to overwrite.");
}
