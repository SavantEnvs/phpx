// php::String::unserialize() / unserialize(options) -> Variant API (toString, toArray, item, serialize,
// print_r, json_encode, foreach). A fixed prelude declares classes whose magic methods throw, so
// deserialized objects reach phpx's exception-propagation paths (upstream fix c37a44e).
#include "phpx_fuzz_common.h"

static const char *kPrelude =
    "class FzThrowStr { public $a; function __toString(): string { throw new Exception('ts'); } }"
    "class FzWake { public $a; public $b; function __wakeup() { if ($this->a === 1) throw new Exception('w'); } }"
    "class FzAA implements ArrayAccess { public $d = [];"
    "  function offsetExists($o): bool { throw new Exception('e'); }"
    "  function offsetGet($o): mixed { if ($o === 0) throw new Exception('g'); return $this->d[$o] ?? null; }"
    "  function offsetSet($o, $v): void { $this->d[$o] = $v; }"
    "  function offsetUnset($o): void {} }"
    "class FzPlain { public $x; protected $y; private $z; }";

extern "C" int LLVMFuzzerInitialize(int *, char ***) { phpx_fuzz_init(kPrelude); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    uint8_t mode = data[0];
    php::String s((const char *) data + 1, size - 1);
    phpx_fuzz_run([&] {
        php::Variant v;
        if (mode & 1) {
            php::Array opts;
            opts.set("allowed_classes", (mode & 2) ? php::Variant(true) : php::Variant(false));
            opts.set("max_depth", php::Variant((zend_long) (mode >> 4)));
            v = s.unserialize(opts);
        } else {
            v = s.unserialize();
        }
        phpx_fuzz_run([&] { v.toString(); });
        phpx_fuzz_run([&] { v.toInt(); v.toFloat(); v.toBool(); });
        phpx_fuzz_run([&] { php::fn::print_r(v, true); });
        phpx_fuzz_run([&] { v.serialize(); });
        phpx_fuzz_run([&] { php::fn::json_encode(v); });
        phpx_fuzz_run([&] { v.item((zend_long) 0); v.item("a"); });
        if (v.isArray()) {
            phpx_fuzz_run([&] {
                php::Array a(v);
                for (auto it = a.begin(); it != a.end(); it++) {
                    php::Variant val = it.value();
                    phpx_fuzz_run([&] { val.toString(); });
                }
                a.slice(1, -1, mode & 4);
                a.toArray();
            });
        }
    });
    return 0;
}
