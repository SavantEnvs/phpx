// Object property / method access by fuzzed name and value: Object::get/set, Variant::attr,
// propertyExists/methodExists, call, static properties and casts (src/core/object.cc, variant.cc).
// A fixed prelude declares classes with typed, readonly, hooked, magic and static properties.
// Inputs can write the prelude's static properties (FzTyped::$st / $sti, shared with FzChild), the
// only prelude state an input can change; they are reset to their declared values after every input.
#include "phpx_fuzz_common.h"

static const char *kPrelude =
    "class FzTyped { public int $i = 1; public ?string $s = null; public array $a = []; public float $f = 0.5;"
    "  protected $p = 2; private $q = 3; public readonly int $ro; static public $st = 'x'; static public int $sti = 4;"
    "  function __construct() { $this->ro = 7; } function m() { return $this->i; } static function sm() { return 1; } }"
    "class FzMagic { private $d = []; function __get($n) { if ($n === 'boom') throw new Exception('g'); return $this->d[$n] ?? null; }"
    "  function __set($n, $v) { if ($n === '') throw new Exception('s'); $this->d[$n] = $v; }"
    "  function __isset($n) { return isset($this->d[$n]); } function __unset($n) { unset($this->d[$n]); }"
    "  function __call($n, $a) { return $n; } function __toString(): string { return 'm'; } }"
    "class FzHook { public string $h { get => strtoupper($this->h); set => trim($value); } "
    "  public int $v { get { return 42; } } function __construct() { $this->h = ' a '; } }"
    "class FzChild extends FzTyped implements Countable { public $extra; function count(): int { return 3; } }";

extern "C" int LLVMFuzzerInitialize(int *, char ***) { phpx_fuzz_init(kPrelude); return 0; }

static php::Variant value(FuzzedDataProvider &p) {
    switch (p.ConsumeIntegralInRange<int>(0, 5)) {
    case 0: return php::Variant((zend_long) p.ConsumeIntegral<int64_t>());
    case 1: return php::Variant(p.ConsumeFloatingPoint<double>());
    case 2: return php::Variant(p.ConsumeBool());
    case 3: return php::Variant();
    case 4: { php::Array a; a.append(php::Variant(phpx_fuzz_str(p, 16))); return a; }
    default: return php::Variant(phpx_fuzz_str(p, 32));
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char *kClasses[] = {"FzTyped", "FzMagic", "FzHook", "FzChild", "stdClass", "ArrayObject"};
    FuzzedDataProvider p(data, size);
    const char *cls = kClasses[p.ConsumeIntegralInRange<int>(0, 5)];
    phpx_fuzz_run([&] {
        php::Object obj = php::newObject(php::String(cls));
        int ops = 0;
        while (p.remaining_bytes() > 0 && ops++ < 64) {
            uint8_t op = p.ConsumeIntegral<uint8_t>();
            php::String name = phpx_fuzz_str(p, 24);
            phpx_fuzz_run([&] {
                switch (op % 12) {
                case 0: obj.get(name); break;
                case 1: obj.set(name, value(p)); break;
                case 2: obj.attr(name); break;
                case 3: obj.attr(php::Variant(value(p))); break;
                case 4: obj.propertyExists(name); obj.methodExists(name); break;
                case 5: if (obj.methodExists(name) || php::String(cls) == php::String("FzMagic")) obj.call(name); break;
                case 6: php::getStaticProperty(php::String(cls), name); break;
                case 7: php::setStaticProperty(php::String(cls), name, value(p)); break;
                case 8: obj.toArray(); php::fn::print_r(obj, true); break;
                case 9: obj.toString(); break;
                case 10: obj.count(); obj.instanceOf(name); break;
                default: obj.serialize(); break;
                }
            });
        }
    });
    phpx_fuzz_run([] {
        php::setStaticProperty(php::String("FzTyped"), php::String("st"), php::Variant("x"));
        php::setStaticProperty(php::String("FzTyped"), php::String("sti"), php::Variant((zend_long) 4));
    });
    return 0;
}
