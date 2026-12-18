// SPDX-License-Identifier: Apache-2.0
#ifndef LAB_STORAGE_H
#define LAB_STORAGE_H

#include <stdint.h>

enum { MASTER_BYTES = 48, COPIES = 2 };

// Wire values shared with cmd/board-proof. A record has passed format and
// checksum validation only. ELS import and the pinned signatures are separate.
enum copy_state { EMPTY = 1, RECORD, OCCUPIED, UNREADABLE, CONFLICT };
struct storage_report {
    uint32_t copies[COPIES];
    uint32_t programmed; // Bit i set after programming and reading back copy i.
};

enum storage_result {
    STORAGE_OK = 0, BAD_GEOMETRY = 0xf100, NO_RECORD, DIFFERENT_RECORD,
    NOT_BLANK, WRITE_FAILED, READBACK_FAILED
};

uint32_t storage_inspect(struct storage_report *report);
uint32_t storage_restore(struct storage_report *report, uint8_t wrapped[MASTER_BYTES]);
uint32_t storage_save(struct storage_report *report, const uint8_t wrapped[MASTER_BYTES]);

#endif
