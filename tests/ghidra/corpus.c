/* Freestanding decompilation inputs. The benchmark inspects the ELF without executing it. */
typedef unsigned long long u64;
typedef unsigned int u32;
typedef signed long long i64;

#define NOINLINE __attribute__((noinline))

struct node {
    const struct node *next;
    int key;
    unsigned flags;
};

NOINLINE u32 bench_sum(const struct node *p) {
    u32 sum = 0;
    while (p) {
        if (p->flags & 1) sum += (u32)p->key;
        p = p->next;
    }
    return sum;
}

NOINLINE i64 bench_divide(i64 value) {
    return value / 37 + value % 37;
}

NOINLINE u32 bench_count(const unsigned char *bytes, unsigned length, unsigned char sought) {
    u32 count = 0;
    for (unsigned i = 0; i < length; i++) count += bytes[i] == sought;
    return count;
}

NOINLINE u64 bench_mix(u64 value) {
    value ^= value >> 30;
    value *= 0xbf58476d1ce4e5b9ULL;
    value ^= value >> 27;
    value *= 0x94d049bb133111ebULL;
    return value ^ (value >> 31);
}

NOINLINE u64 bench_switch(unsigned mode, u64 x, u64 y) {
    switch (mode) {
    case 0: return x + y;
    case 1: return x - y;
    case 2: return x * y;
    case 3: return x ^ y;
    case 4: return x | y;
    case 5: return (x << 7) | (x >> 57);
    case 6: return bench_mix(x);
    default: return y;
    }
}

NOINLINE int bench_compare(int x, int y) {
    return (x > y) - (x < y);
}

NOINLINE double bench_dot(const double *x, const double *y, unsigned n) {
    double result = 0.0;
    for (unsigned i = 0; i < n; i++) result += x[i] * y[i];
    return result;
}

NOINLINE u32 bench_callback(u32 (*callback)(u32), u32 value) {
    return callback(value) + 1;
}

NOINLINE u32 bench_increment(u32 value) {
    return value + 7;
}

static volatile u64 input;
static volatile double fp_sink;
static volatile u64 sink;

void entry(void) {
    u64 x = input;
    struct node node = {0, (int)x, (unsigned)x};
    unsigned char bytes[] = {1, 2, 1, 3};
    double a[] = {(double)(int)x, 2.0};
    double b[] = {3.0, 4.0};
    sink = bench_sum(&node) + (u64)bench_divide((i64)x) + bench_count(bytes, 4, (unsigned char)x)
        + bench_switch((unsigned)x, x, x + 1) + (u64)bench_compare((int)x, node.flags >> 1)
        + bench_callback(bench_increment, (u32)x);
    fp_sink = bench_dot(a, b, 2);
}
