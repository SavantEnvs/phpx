// Bundled wren-gc collector (thirdparty/wren-gc, used by phpx's native GC) driven by a byte-coded op
// sequence: allocate objects of fuzzed sizes/alignments, link them, root/unroot, collect, abandon,
// suppress finalizers and query reachability. The harness only keeps pointers the collector has
// promised to keep alive (reachable from the roots), so any memory error is in the collector.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fuzzer/FuzzedDataProvider.h>
extern "C" {
#include "wren_gc.h"
}

namespace {
struct alignas(std::max_align_t) Node {
    Node *child[2];
    uint32_t magic;
};
constexpr int kSlots = 16, kRoots = 4;
struct State {
    Node *slot[kSlots];
    Node *root[kRoots];
};
// type_data points at one of these sizes; the two huge ones exercise the size-overflow rejection.
size_t g_sizes[8];

size_t objectSize(const void *type_data) { return *static_cast<const size_t *>(type_data); }
bool hasFinalizer(const void *type_data) { return type_data == &g_sizes[1] || type_data == &g_sizes[3]; }
void finalize(void *payload) { static_cast<Node *>(payload)->magic ^= 0xffffffffu; }
void destroy(void *payload) { static_cast<Node *>(payload)->magic = 0; }
void trace(void *payload, WrenGcVisitFn visit, void *ctx) {
    Node *n = static_cast<Node *>(payload);
    visit(n->child[0], ctx);
    visit(n->child[1], ctx);
}
void markRoots(WrenGcVisitFn visit, void *ctx, void *roots_ctx) {
    State *s = static_cast<State *>(roots_ctx);
    for (Node *r : s->root) visit(r, ctx);
}

// Drop handles to objects the next collection is allowed to free.
void prune(WrenGcHeap *heap, State &s) {
    for (Node *&p : s.slot)
        if (p && !wren_gc_is_reachable(heap, p)) p = nullptr;
}
void forget(State &s, Node *dead) {
    for (Node *&p : s.slot) if (p == dead) p = nullptr;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzedDataProvider p(data, size);
    for (int i = 0; i < 6; i++) g_sizes[i] = sizeof(Node) + p.ConsumeIntegralInRange<size_t>(0, 4096);
    g_sizes[6] = SIZE_MAX;
    g_sizes[7] = SIZE_MAX - wren_gc_header_size() + 1;

    State s;
    memset(&s, 0, sizeof(s));
    WrenGcConfig cfg;
    wren_gc_config_init(&cfg);
    cfg.initial_heap_size = p.ConsumeIntegralInRange<size_t>(0, 1 << 16);
    cfg.minimum_heap_size = p.ConsumeIntegralInRange<size_t>(0, 1 << 16);
    cfg.heap_growth_percent = p.ConsumeIntegral<uint8_t>();
    cfg.mark_roots = markRoots;
    cfg.roots_context = &s;
    cfg.object_size = objectSize;
    cfg.trace = trace;
    cfg.has_finalizer = hasFinalizer;
    cfg.finalize = finalize;
    cfg.destroy = destroy;
    WrenGcHeap *heap = wren_gc_heap_new(&cfg);
    if (!heap) return 0;

    static const size_t kAlign[] = {0, 1, 2, 4, 8, 16, 32, 64, 3, 6, 128, 4096};
    // wren_gc_abandon is the API for a construction that failed right after allocation (phpx's native
    // GC uses it that way), so only the newest object, before anything links or roots it, is abandoned.
    Node *fresh = nullptr;
    int ops = 0;
    while (p.remaining_bytes() > 0 && ops++ < 512) {
        uint8_t op = p.ConsumeIntegral<uint8_t>();
        int a = p.ConsumeIntegralInRange<int>(0, kSlots - 1);
        int b = p.ConsumeIntegralInRange<int>(0, kSlots - 1);
        switch (op % 9) {
        case 0: {  // allocate (may collect first)
            fresh = nullptr;
            prune(heap, s);
            size_t align = kAlign[p.ConsumeIntegralInRange<size_t>(0, sizeof(kAlign) / sizeof(kAlign[0]) - 1)];
            Node *n = static_cast<Node *>(wren_gc_allocate(heap, align, &g_sizes[b % 8]));
            if (n) {
                memset(n, 0, g_sizes[b % 8]);
                n->magic = 0x4e4f4445;
                s.slot[a] = n;
            }
            fresh = n;
            break;
        }
        case 1: if (s.slot[a]) s.slot[a]->child[b & 1] = s.slot[b]; fresh = nullptr; break;
        case 2: s.root[a % kRoots] = s.slot[b]; fresh = nullptr; break;
        case 3: s.root[a % kRoots] = nullptr; break;
        case 4: prune(heap, s); wren_gc_collect(heap); fresh = nullptr; break;
        case 5: if (fresh) { forget(s, fresh); wren_gc_abandon(heap, fresh); fresh = nullptr; } break;
        case 6: if (s.slot[a]) wren_gc_suppress_finalizer(s.slot[a]); break;
        case 7: if (s.slot[a]) { wren_gc_is_reachable(heap, s.slot[a]); wren_gc_is_finalized(s.slot[a]); wren_gc_type_data(s.slot[a]); } break;
        default: { WrenGcStats st = wren_gc_stats(heap); (void) st; break; }
        }
    }
    wren_gc_heap_free(heap);
    return 0;
}
