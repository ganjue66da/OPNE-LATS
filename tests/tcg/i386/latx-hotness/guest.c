/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Freestanding x86 Linux init: chained hot loops, phase change and SMC. */
typedef unsigned long u64;

static long syscall6(long n, long a, long b, long c, long d, long e, long f)
{
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;

    __asm__ volatile("syscall" : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c),
                       "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

static void write_text(const char *text)
{
    unsigned len = 0;

    while (text[len]) {
        len++;
    }
    syscall6(1, 1, (long)text, len, 0, 0, 0);
}

#ifdef HOTNESS_TIERED_FIXTURE
static void write_number(u64 n)
{
    char digits[21];
    unsigned len = 0;
    do {
        digits[len++] = '0' + n % 10;
        n /= 10;
    } while (n);
    for (unsigned i = 0; i < len / 2; i++) {
        char c = digits[i];
        digits[i] = digits[len - i - 1];
        digits[len - i - 1] = c;
    }
    syscall6(1, 1, (long)digits, len, 0, 0, 0);
    write_text("\n");
}
#endif

static u64 now(void)
{
    struct { long sec, nsec; } ts;

    if (syscall6(228, 1, (long)&ts, 0, 0, 0, 0)) {
        return 0;
    }
    return ts.sec * 1000000000UL + ts.nsec;
}

static int phase(void *code, int expected, u64 duration_ns)
{
    int (*run)(void) = code;
    u64 start = now();

    do {
        if (run() != expected) {
            return 0;
        }
    } while (now() - start < duration_ns);
    return 1;
}

static void finish(int success)
{
    write_text(success ? "HOTNESS_GUEST_PASS\n" : "HOTNESS_GUEST_FAIL\n");
    /* LINUX_REBOOT_CMD_POWER_OFF; PID 1 must not exit. */
    syscall6(169, 0xfee1dead, 672274793, 0x4321fedc, 0, 0, 0);
    for (;;) {
        syscall6(34, 0, 0, 0, 0, 0, 0);
    }
}

static void write_phase(const char *text)
{
#ifdef HOTNESS_PHASE_SYNC
    char line[96] = "HOTNESS_SYNC ";
    unsigned len = sizeof("HOTNESS_SYNC ") - 1;
    char ack;

    while (*text && len < sizeof(line)) {
        line[len++] = *text++;
    }
    if (*text || syscall6(1, 1, (long)line, len, 0, 0, 0) != len ||
        syscall6(0, 0, (long)&ack, 1, 0, 0, 0) != 1 || ack != '\n') {
        finish(0);
    }
#else
    write_text(text);
#endif
}

#ifdef HOTNESS_BOUNDARY_FIXTURE
static void branch32(unsigned char *slot, unsigned char *target)
{
    unsigned displacement = target - (slot + 4);
    for (unsigned i = 0; i < 4; i++) {
        slot[i] = displacement >> (8 * i);
    }
}

static void call_loop(void)
{
    unsigned char *a = (void *)0x10004000UL, *b = a + 4096;
    static const unsigned char loop[] = {
        0xb9, 0x50, 0xc3, 0, 0, 0x31, 0xc0,
        0xe8, 0, 0, 0, 0, 0xff, 0xc9, 0x75, 0xf7, 0xc3,
    };
    if (syscall6(9, (long)a, 8192, 3, 0x32, -1, 0) != (long)a) {
        finish(0);
    }
    for (unsigned i = 0; i < sizeof(loop); i++) {
        a[i] = loop[i];
    }
    branch32(a + 8, b);
#ifdef HOTNESS_RAS_HELPER_FIXTURE
    /* A helper-bearing TB ends before RET so the strict Quicktrans backend
     * can execute PUSHFQ/POPFQ inside a live native CALL/RET pair. */
    b[0] = 0x9c; b[1] = 0x9d; b[2] = 0xeb; b[3] = 12;
    b += 16;
#endif
    b[0] = 0x83; b[1] = 0xc0; b[2] = 1; b[3] = 0xc3;
    if (syscall6(10, (long)a, 8192, 5, 0, 0, 0)) {
        finish(0);
    }
    write_phase("HOTNESS_CALL_LOOP_BEGIN\n");
    if (!phase(a, 50000, 3000000000UL)) {
        finish(0);
    }
    write_phase("HOTNESS_CALL_LOOP_PASS\n");
}

/*
 * Exercise SIMD state across Quicktrans entry/exit and a native hot loop.
 * The first data read also faults in a previously untouched anonymous page.
 */
static void simd_loop(void)
{
    unsigned char *a = (void *)0x10006000UL, *b = a + 4096;
    static const unsigned char loop[] = {
        0xb9, 0x50, 0xc3, 0, 0, 0x66, 0x0f, 0xef, 0xc0,
        0x66, 0x0f, 0xfe, 0x05, 0, 0, 0, 0,
        0xff, 0xc9, 0x75, 0xf4, 0x66, 0x0f, 0x7e, 0xc0, 0xc3,
    };
    if (syscall6(9, (long)a, 8192, 3, 0x32, -1, 0) != (long)a) {
        finish(0);
    }
    for (unsigned i = 0; i < sizeof(loop); i++) {
        a[i] = loop[i];
    }
    branch32(a + 13, b);
    if (syscall6(10, (long)a, 4096, 5, 0, 0, 0)) {
        finish(0);
    }
    write_phase("HOTNESS_SIMD_BEGIN\n");
    if (!phase(a, 0, 2000000000UL)) {
        finish(0);
    }
    for (unsigned i = 0; i < 4; i++) {
        b[i * 4] = 1;
    }
    if (!phase(a, 50000, 2000000000UL)) {
        finish(0);
    }
    write_phase("HOTNESS_SIMD_PASS\n");
}

/* The ADD immediate is on page 1; both pages belong to a single TB. */
static void cross_page_instruction(void)
{
    unsigned char *a = (void *)0x10008000UL, *b = a + 4096;
    static const unsigned char entry[] = {
        0xb9, 0x50, 0xc3, 0, 0, 0x31, 0xc0, 0xe9, 0, 0, 0, 0,
    };
    static const unsigned char loop[] = {
        0x83, 0xc0, 1, 0xff, 0xc9, 0x75, 0xf9, 0xc3,
    };
#ifdef HOTNESS_AOT_PHASE_REPLAY
    /* Exercise bytes that were never in the seed. */
    const int smc_version = 4, remap_version = 5;
#else
    const int smc_version = 2, remap_version = 3;
#endif
    long fd = syscall6(319, (long)"hotness-span", 0, 0, 0, 0, 0);
    if (fd < 0 || syscall6(77, fd, 8192, 0, 0, 0, 0) ||
        syscall6(9, (long)a, 4096, 3, 0x32, -1, 0) != (long)a) {
        finish(0);
    }
    /* Keep the original second page mapped while replacing the executable
     * mapping. The remap changes only its PTE, not the old code page. */
    long backing = syscall6(9, 0, 8192, 3, 1, fd, 0);
    if (backing < 0) finish(0);
    unsigned char *original = (void *)backing, *replacement = original + 4096;
    for (unsigned i = 2; i < sizeof(loop); i++) {
        original[i - 2] = replacement[i - 2] = loop[i];
    }
    replacement[0] = remap_version;
    for (unsigned i = 0; i < sizeof(entry); i++) a[i] = entry[i];
    a[4094] = loop[0];
    a[4095] = loop[1];
    branch32(a + 8, a + 4094);
    if (syscall6(9, (long)b, 4096, 5, 0x11, fd, 0) != (long)b ||
        syscall6(10, (long)a, 4096, 5, 0, 0, 0) ||
        *(volatile unsigned char *)b != 1) finish(0);
    write_phase("HOTNESS_CROSS_PAGE_BEGIN\n");
    if (!phase(a, 50000, 2000000000UL)) finish(0);
    if (syscall6(10, (long)b, 4096, 3, 0, 0, 0)) finish(0);
    b[0] = smc_version;
    if (syscall6(10, (long)b, 4096, 5, 0, 0, 0)) finish(0);
    write_phase("HOTNESS_CROSS_PAGE_SMC\n");
    if (!phase(a, smc_version * 50000, 2000000000UL)) finish(0);
    if (syscall6(9, (long)b, 4096, 5, 0x11, fd, 4096) != (long)b ||
        *(volatile unsigned char *)b != remap_version ||
        *(volatile unsigned char *)original != smc_version) finish(0);
    write_phase("HOTNESS_CROSS_PAGE_REMAP\n");
    if (!phase(a, remap_version * 50000, 2000000000UL)) finish(0);
    write_phase("HOTNESS_CROSS_PAGE_PASS\n");
#ifdef HOTNESS_AOT_PHASE_FIXTURE
    /* Leave version 1 hot and live in the final save snapshot. A reload
     * first exercises its saved TU and then introduces unseen versions. */
    if (syscall6(10, (long)b, 4096, 3, 0, 0, 0)) finish(0);
    b[0] = 1;
    if (syscall6(10, (long)b, 4096, 5, 0, 0, 0)) finish(0);
    write_phase("HOTNESS_CROSS_PAGE_RESTORE\n");
    if (!phase(a, 50000, 2000000000UL)) finish(0);
#endif
}

#ifdef HOTNESS_AOT_PHASE_FIXTURE
/* The seed never executes the successor on the second page. Replay first
 * warms the same loop and then takes that successor with flags still live. */
static int cold_exit_phase(void *code, int arg, int expected, u64 duration_ns)
{
    int (*run)(int) = code;
    u64 start = now();

    do {
        /* Keep the short cold-exit path visible to timed sampling. */
        for (unsigned i = 0; i < (arg ? 256 : 1); i++) {
            if (run(arg) != expected) {
                return 0;
            }
        }
    } while (now() - start < duration_ns);
    return 1;
}

#ifdef HOTNESS_AOT_OVERLAP_FIXTURE
#ifdef HOTNESS_AOT_OVERLAP_REREAD
static void overlap_enter_successor(void *entry, int expected)
{
    u64 start = now();

    do {
        for (unsigned i = 0; i < 4096; i++) {
            int result = 0, iterations = 1, take = 0;

            /* The successor adds two, then loops to the spanning ADD.
             * Set ECX to one so the loop returns after that ADD. */
            __asm__ volatile("call *%[entry]"
                             : "+a"(result), "+c"(iterations), "+D"(take)
                             : [entry] "r"(entry) : "cc", "memory");
            if (result != expected) finish(0);
        }
    } while (now() - start < 2000000000UL);
}
#endif

static void aot_overlap_growth(void)
{
    unsigned char *a = (void *)0x10011000UL, *b = a + 4096;
    static const unsigned char entry[] = {
        0xb9, 0x50, 0xc3, 0, 0, 0x31, 0xc0, 0xe9, 0, 0, 0, 0,
    };
    static const unsigned char loop[] = {
        1,                             /* immediate of spanning add eax,1 */
        0xff, 0xc9, 0x74, 0x0b,         /* dec ecx; jz b+16 */
        0x85, 0xff,                     /* test edi,edi */
        0x0f, 0x85, 0x13, 0, 0, 0,      /* jnz b+32 */
        0xeb, 0xef, 0x90, 0xc3,          /* jmp b-2; nop; ret */
    };
    static const unsigned char successor[] = {
        0x83, 0xc0, 2, 0xe9, 0xd6, 0xff, 0xff, 0xff, /* add; jmp b-2 */
    };
    if (syscall6(9, (long)a, 8192, 3, 0x32, -1, 0) != (long)a) finish(0);
    for (unsigned i = 0; i < sizeof(entry); i++) a[i] = entry[i];
    for (unsigned i = 0; i < sizeof(loop); i++) b[i] = loop[i];
    for (unsigned i = 0; i < sizeof(successor); i++) b[32 + i] = successor[i];
    a[4094] = 0x83; a[4095] = 0xc0;
    branch32(a + 8, a + 4094);
#if defined(HOTNESS_AOT_PHASE_REPLAY) && !defined(HOTNESS_AOT_OVERLAP_REREAD)
    b[0] = 4;
#endif
    if (syscall6(10, (long)a, 8192, 5, 0, 0, 0)) finish(0);
#if defined(HOTNESS_AOT_PHASE_REPLAY) && !defined(HOTNESS_AOT_OVERLAP_REREAD)
    /* The changed immediate prevents a cache hit. Execute only the RET
     * before restoring b[0] so that its independent JIT key stays live. */
    ((void (*)(void))(b + 16))();
    if (syscall6(10, (long)b, 4096, 3, 0, 0, 0)) finish(0);
    b[0] = 1;
    if (syscall6(10, (long)b, 4096, 5, 0, 0, 0)) finish(0);
#endif
#ifdef HOTNESS_AOT_OVERLAP_REREAD
    /* The newly recorded member is the first entry into this TU. */
    write_phase("HOTNESS_OVERLAP_REREAD\n");
    overlap_enter_successor(b + 32, 3);
    if (syscall6(10, (long)b, 4096, 3, 0, 0, 0)) finish(0);
    b[0] = 4;
    if (syscall6(10, (long)b, 4096, 5, 0, 0, 0)) finish(0);
    write_phase("HOTNESS_OVERLAP_SMC\n");
    overlap_enter_successor(b + 32, 6);
#else
    write_phase("HOTNESS_OVERLAP_WARM\n");
    if (!cold_exit_phase(a, 0, 50000, 2500000000UL)) finish(0);
#ifdef HOTNESS_AOT_PHASE_REPLAY
    write_phase("HOTNESS_OVERLAP_GROW\n");
    if (!cold_exit_phase(a, 1, 149998, 2500000000UL)) finish(0);
#endif
#endif
    write_phase("HOTNESS_OVERLAP_PASS\n");
}
#endif

static void aot_cold_exit(int target)
{
    unsigned char *a = (void *)(target ? 0x1000c000UL : 0x1000a000UL);
    unsigned char *b = a + 4096;
    static const unsigned char next_loop[] = {
        0xc3,                           /* return when the count reaches 0 */
        0xb9, 0x50, 0xc3, 0, 0, 0x31, 0xc0, /* mov ecx,50000; xor eax,eax */
        0xff, 0xc9, 0x74, 0xf4,         /* dec ecx; jz return */
        0x83, 0xff, 0, 0x74, 0xf7,      /* cmp edi,0; jz loop, else page b */
    };
    static const unsigned char target_loop[] = {
        0xc3,
        0xb9, 0x50, 0xc3, 0, 0, 0x31, 0xc0,
        0xff, 0xc9, 0x74, 0xf4,
        0x83, 0xff, 0, 0x0f, 0x85, 0, 0, 0, 0, /* jnz page b */
        0xeb, 0xf1,                    /* jmp loop */
    };
    static const unsigned char cold[] = {
        0x9f, 0x0f, 0xb6, 0xc4, 0xc3,  /* lahf; movzx eax,ah; ret */
    };
    unsigned char *start = target ? a : b - sizeof(next_loop);
    const unsigned char *loop = target ? target_loop : next_loop;
    unsigned size = target ? sizeof(target_loop) : sizeof(next_loop);

    if (syscall6(9, (long)a, 8192, 3, 0x32, -1, 0) != (long)a) finish(0);
    for (unsigned i = 0; i < size; i++) start[i] = loop[i];
    for (unsigned i = 0; i < sizeof(cold); i++) b[i] = cold[i];
    if (target) branch32(start + 17, b);
    if (syscall6(10, (long)a, 8192, 5, 0, 0, 0)) finish(0);
    write_phase(target ? "HOTNESS_AOT_TARGET_WARM\n" : "HOTNESS_AOT_NEXT_WARM\n");
    if (!cold_exit_phase(start + 1, 0, 0, 2000000000UL)) finish(0);
#ifdef HOTNESS_AOT_PHASE_REPLAY
    write_phase(target ? "HOTNESS_AOT_TARGET_TAKE\n" : "HOTNESS_AOT_NEXT_TAKE\n");
    if (!cold_exit_phase(start + 1, 1, 0x02, 1000000000UL)) finish(0);
#endif
    write_phase(target ? "HOTNESS_AOT_TARGET_PASS\n" : "HOTNESS_AOT_NEXT_PASS\n");
}
#else
/* A taken hot backedge kills flags; the cold page must observe the last
 * TEST result. The cold successor is initially missing from the live graph. */
static void cold_flag_exit(void)
{
    unsigned char *a = (void *)0x1000a000UL;
    static const unsigned char loop[] = {
        0xb9, 0x50, 0xc3, 0, 0, /* mov ecx,50000 */
        0x83, 0xe9, 1,         /* sub ecx,1 */
        0x85, 0xc9,            /* test ecx,ecx */
        0x75, 0xf9,            /* jne back to SUB */
        0x9f, 0x0f, 0xb6, 0xc4, 0xc3, /* lahf; movzx eax,ah; ret */
    };
    if (syscall6(9, (long)a, 8192, 3, 0x32, -1, 0) != (long)a) finish(0);
    for (unsigned i = 0; i < sizeof(loop); i++) a[4084 + i] = loop[i];
    if (syscall6(10, (long)a, 8192, 5, 0, 0, 0)) finish(0);
    write_phase("HOTNESS_COLD_FLAGS_BEGIN\n");
    if (!phase(a + 4084, 0x46, 2000000000UL)) finish(0);
    write_phase("HOTNESS_COLD_FLAGS_PASS\n");
}

/* The hot fallthrough loops through a flag-killing SUB. Only the taken
 * cold edge needs its flags, and that edge lives outside the admitted TU. */
static void cold_target_flag_exit(void)
{
    unsigned char *a = (void *)0x1000c000UL, *b = a + 4096;
    static const unsigned char loop[] = {
        0xb9, 0x50, 0xc3, 0, 0, /* mov ecx,50000 */
        0x83, 0xe9, 1,         /* sub ecx,1 */
        0x0f, 0x84, 0, 0, 0, 0, /* jz cold page */
        0xe9, 0, 0, 0, 0,      /* jmp SUB */
    };
    static const unsigned char cold[] = {
        0x9f, 0x0f, 0xb6, 0xc4, 0xc3, /* lahf; movzx eax,ah; ret */
    };
    if (syscall6(9, (long)a, 8192, 3, 0x32, -1, 0) != (long)a) finish(0);
    for (unsigned i = 0; i < sizeof(loop); i++) a[i] = loop[i];
    for (unsigned i = 0; i < sizeof(cold); i++) b[i] = cold[i];
    branch32(a + 10, b);
    branch32(a + 15, a + 5);
    if (syscall6(10, (long)a, 8192, 5, 0, 0, 0)) finish(0);
    write_phase("HOTNESS_COLD_TARGET_FLAGS_BEGIN\n");
    if (!phase(a, 0x46, 2000000000UL)) finish(0);
    write_phase("HOTNESS_COLD_TARGET_FLAGS_PASS\n");
}

#endif

static void boundary_remap(void)
{
    unsigned char *a = (void *)0x10002000UL, *b = (void *)0x10010000UL;
    static const unsigned char entry[] = {
        0xb9, 0x50, 0xc3, 0, 0, 0x31, 0xc0, 0xe9, 0, 0, 0, 0,
    };
    static const unsigned char body[] = {
        0x83, 0xc0, 1, 0xff, 0xc9, 0x0f, 0x85, 0, 0, 0, 0, 0xc3,
    };
    long fd = syscall6(319, (long)"hotness-remap", 0, 0, 0, 0, 0);
    if (fd < 0 || syscall6(77, fd, 8192, 0, 0, 0, 0) ||
        syscall6(9, (long)a, 4096, 3, 0x32, -1, 0) != (long)a) {
        finish(0);
    }
    /* Keep both file pages alive at a separate address. Remapping b then
     * changes only the PTE; it does not write or free the old code page. */
    long backing = syscall6(9, 0, 8192, 3, 1, fd, 0);
    if (backing < 0) {
        finish(0);
    }
    for (unsigned i = 0; i < sizeof(entry); i++) {
        a[i] = entry[i];
    }
#ifdef HOTNESS_AOT_PHASE_REPLAY
    const unsigned remap_version = 3;
#else
    const unsigned remap_version = 2;
#endif
    for (unsigned version = 0; version < 2; version++) {
        unsigned char *copy = (unsigned char *)backing + version * 4096;

        for (unsigned i = 0; i < sizeof(body); i++) {
            copy[i] = body[i];
        }
        copy[2] = version ? remap_version : 1;
        /* Encode the displacement for the eventual executable address b. */
        unsigned displacement = (unsigned long)(a + 7) -
                                (unsigned long)(b + 11);
        for (unsigned i = 0; i < 4; i++) {
            copy[7 + i] = displacement >> (8 * i);
        }
    }
    branch32(a + 8, b);
    if (syscall6(9, (long)b, 4096, 5, 0x11, fd, 0) != (long)b ||
        syscall6(10, (long)a, 4096, 5, 0, 0, 0)) {
        finish(0);
    }
    /* AOT may enter on a before the first fetch on b. Install b's PTE
     * without executing it, so the loader can validate both dependencies. */
    if (*(volatile unsigned char *)b != body[0]) finish(0);
    /* b is neither the entry page nor its neighbor. */
    write_phase("HOTNESS_BOUNDARY_BEGIN\n");
    if (!phase(a, 50000, 3000000000UL)) {
        finish(0);
    }
    if (syscall6(9, (long)b, 4096, 5, 0x11, fd, 4096) != (long)b) {
        finish(0);
    }
    write_phase("HOTNESS_BOUNDARY_REMAP\n");
    if (!phase(a, remap_version * 50000, 2000000000UL)) {
        finish(0);
    }
    write_phase("HOTNESS_BOUNDARY_PASS\n");
#ifdef HOTNESS_AOT_PHASE_FIXTURE
    if (syscall6(9, (long)b, 4096, 5, 0x11, fd, 0) != (long)b) {
        finish(0);
    }
    write_phase("HOTNESS_BOUNDARY_RESTORE\n");
    if (!phase(a, 50000, 2000000000UL)) finish(0);
#endif
}
#endif

void _start(void)
{
    /* mov ecx,50000; xor eax,eax; add eax,1; dec ecx; jnz -7; ret */
    static const unsigned char loop[] = {
        0xb9, 0x50, 0xc3, 0, 0, 0x31, 0xc0,
        0x83, 0xc0, 1, 0xff, 0xc9, 0x75, 0xf9, 0xc3,
    };
    unsigned char *a = (void *)0x10000000UL;
    unsigned char *b = a + 4096;

    if (syscall6(9, (long)a, 8192, 7, 0x32, -1, 0) != (long)a) {
        finish(0);
    }
    for (unsigned i = 0; i < sizeof(loop); i++) {
        a[i] = b[i] = loop[i];
    }
#ifdef HOTNESS_TIERED_FIXTURE
    /*
     * Ordinary executable mappings are eligible for TU. Writable-code
     * coverage is retained by the default profiler fixture.
     */
    if (syscall6(10, (long)a, 8192, 5, 0, 0, 0)) {
        finish(0);
    }
#ifndef HOTNESS_COLD_PAGES
#define HOTNESS_COLD_PAGES 512
#endif
    unsigned char *cold = (void *)0x20000000UL;
    if (syscall6(9, (long)cold, HOTNESS_COLD_PAGES * 4096,
                 3, 0x32, -1, 0) != (long)cold) {
        finish(0);
    }
    for (unsigned i = 0; i < HOTNESS_COLD_PAGES; i++) {
        unsigned char *p = cold + i * 4096;
        /*
         * mov eax,i+1; ret. Execute each distinct page exactly once.
         * Distinct bytes also prevent AOT page deduplication from hiding
         * cold translated payload in the full-cache reference.
         */
        unsigned value = i + 1;
        p[0] = 0xb8;
        for (unsigned j = 0; j < 4; j++) {
            p[j + 1] = value >> (j * 8);
        }
        p[5] = 0xc3;
    }
    if (syscall6(10, (long)cold, HOTNESS_COLD_PAGES * 4096, 5, 0, 0, 0)) {
        finish(0);
    }
    write_text("HOTNESS_COLD_BEGIN\n");
    u64 cold_start = now();
    for (unsigned i = 0; i < HOTNESS_COLD_PAGES; i++) {
        if (((int (*)(void))(cold + i * 4096))() != (int)i + 1) {
            finish(0);
        }
    }
    u64 cold_ns = now() - cold_start;
    write_text("HOTNESS_COLD_NS ");
    write_number(cold_ns);
    write_text("HOTNESS_COLD_END\n");
#endif
#ifdef HOTNESS_BOUNDARY_FIXTURE
#ifdef HOTNESS_AOT_PHASE_FIXTURE
    aot_cold_exit(0);
    aot_cold_exit(1);
#else
    cold_flag_exit();
    cold_target_flag_exit();
#endif
    cross_page_instruction();
    boundary_remap();
    call_loop();
    simd_loop();
#if defined(HOTNESS_AOT_PHASE_FIXTURE) && defined(HOTNESS_AOT_OVERLAP_FIXTURE)
    aot_overlap_growth();
#endif
#endif
    write_phase("HOTNESS_PHASE_A pc=0x10000007\n");
    if (!phase(a, 50000, 3000000000UL)) {
        finish(0);
    }
    write_phase("HOTNESS_PHASE_B pc=0x10001007\n");
    if (!phase(b, 50000, 3000000000UL)) {
        finish(0);
    }
    /* A store into already translated code must invalidate its old TB. */
#ifdef HOTNESS_TIERED_FIXTURE
    if (syscall6(10, (long)a, 4096, 7, 0, 0, 0)) {
        finish(0);
    }
#endif
    a[9] = 2;
    __asm__ volatile("mfence" : : : "memory");
#ifdef HOTNESS_TIERED_FIXTURE
    if (syscall6(10, (long)a, 4096, 5, 0, 0, 0)) {
        finish(0);
    }
#endif
    write_phase("HOTNESS_PHASE_INVALIDATED\n");
    if (!phase(b, 50000, 1500000000UL)) {
        finish(0);
    }
    write_phase("HOTNESS_PHASE_SMC pc=0x10000007\n");
    if (!phase(a, 100000, 3000000000UL)) {
        finish(0);
    }
#ifdef HOTNESS_AOT_PHASE_FIXTURE
    if (syscall6(10, (long)a, 4096, 3, 0, 0, 0)) finish(0);
    a[9] = 1;
    if (syscall6(10, (long)a, 4096, 5, 0, 0, 0)) finish(0);
    write_phase("HOTNESS_PHASE_RESTORE\n");
    if (!phase(a, 50000, 2000000000UL)) finish(0);
#endif
#ifdef HOTNESS_AOT_RECYCLE_FIXTURE
    /* Use many distinct entry points without mapping thousands of pages.
     * With --tb-size 16 this forces a user MTCC flush after the reload. */
    enum { entries = 90112, stride = 32, size = entries * stride };
    unsigned char *code = (void *)0x30000000UL;
    if (syscall6(9, (long)code, size, 3, 0x32, -1, 0) != (long)code) {
        finish(0);
    }
    for (unsigned i = 0; i < entries; i++) {
        unsigned char *p = code + i * stride;
        p[0] = 0xb8; /* mov eax,i; ret */
        for (unsigned j = 0; j < 4; j++) p[j + 1] = i >> (8 * j);
        p[5] = 0xc3;
    }
    if (syscall6(10, (long)code, size, 5, 0, 0, 0)) finish(0);
    write_phase("HOTNESS_RECYCLE_BEGIN\n");
    for (unsigned i = 0; i < entries; i++) {
        if (((int (*)(void))(code + i * stride))() != (int)i) finish(0);
    }
    write_phase("HOTNESS_RECYCLE_RELOAD\n");
    if (!phase(a, 50000, 2000000000UL)) finish(0);
#endif
    finish(1);
}
