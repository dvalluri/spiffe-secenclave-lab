// SPDX-License-Identifier: Apache-2.0
// Host test double. Only the native test build has this directory on its
// include path. Deliberately omit erase and nonvolatile configuration APIs.
#ifndef LAB_TEST_FLASH_H
#define LAB_TEST_FLASH_H

#include <stdbool.h>
#include <stdint.h>

typedef int status_t;
enum { kStatus_Success = 0, kStatus_FLASH_CommandFailure = 1, kStatus_FLASH_CompareError = 2 };
typedef struct {
    uint32_t PFlashBlockBase, PFlashTotalSize, PFlashBlockCount;
    uint32_t PFlashPageSize, PFlashSectorSize;
    bool useAhbRead;
} flash_config_t;

status_t FLASH_Init(flash_config_t *flash);
status_t FLASH_VerifyErase(flash_config_t *flash, uint32_t addr, uint32_t size);
status_t FLASH_Program(flash_config_t *flash, uint32_t addr, uint8_t *src, uint32_t size);
status_t FLASH_Read(flash_config_t *flash, uint32_t addr, uint8_t *dst, uint32_t size);

struct test_syscon { uint32_t NVM_CTRL; };
extern struct test_syscon test_syscon;
#define SYSCON (&test_syscon)
#define SYSCON_NVM_CTRL_CLR_FLASH_CACHE_MASK 1u
#define __DSB() ((void)0)
#define __ISB() ((void)0)
#endif
