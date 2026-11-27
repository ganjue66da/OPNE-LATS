/*
 * SPDX-FileCopyrightText: 2024-2026 LATS Project Authors
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef SYS_AOT_INTERNAL_H
#define SYS_AOT_INTERNAL_H

#include "sys-aot.h"
#include "qemu/rcu.h"

/* Runtime-only index; the page hash was checked against the file at open. */
typedef struct AOTPageIndexEntry {
    uint64_t offset;
    uint32_t hash;
} AOTPageIndexEntry;

typedef struct AOTTUEntry {
    uint64_t key;
    uint32_t anchor;
    uint32_t source;
    uint32_t record_offset;
    uint32_t member;
} AOTTUEntry;

typedef struct AOTTUDirectIndex {
    const page_info_array_t *pages;
    AOTTUEntry *entries;
    uint32_t *bucket;
    unsigned shift;
} AOTTUDirectIndex;

bool aot_build_tu_direct_index(AOTTUDirectIndex *index, const uint8_t *file,
                               const page_info_array_t *pages);
uint64_t aot_tu_entry_key(uint32_t page_hash, unsigned offset,
                         uint64_t cs_base, uint32_t flags, uint32_t cflags);

typedef struct AOTPublishedFile {
    struct rcu_head rcu;
    void *tb_ptr;
    uint64_t size;
    AOTPageIndexEntry *hash_table;
    uint32_t hash_size;
    uint32_t generation;
    bool has_native_core;
    AOTEntryIndex entry_index;
    AOTTUDirectIndex direct_index;
} AOTPublishedFile;

/* Cache file mappings, writer state and hash tables shared inside AOT SBT. */
extern int out_tb_file_control;
extern FILE *out_tb_file;
extern char *out_tb_filename;
extern char *hash_file_name;
extern char *aot_file_path;
extern int in_tb_hash_file;
extern const char *in_tb_hash_filename;
extern uint64_t *in_tb_hash_ptr;

extern AOTPublishedFile *core_aot_file, *user_aot_file;
extern __thread uint32_t aot_hash_size;
extern __thread uint32_t aot_file_generation;

extern __thread void *in_tb_ptr;
extern __thread AOTPageIndexEntry *hash_table;

AOTPublishedFile *load_aot_file(const char *file_name, uint32_t aot_mode);

#endif
