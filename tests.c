/*
 * NCam self-tests (built via `make tests` / `cmake -DBUILD_TESTS=ON`)
 *
 * Guidelines for tests.c (keep this a single, fast, deterministic file):
 *  - Scope: unit & regression tests against existing public C APIs only.
 *    Never add `#ifdef BUILD_TESTS` hooks or un-static internals in production
 *    files just to test them.
 *  - Include: parsers/formatters/round-trips, security invariants (auth, CSRF,
 *    path safety, bounds), crypto/math/bit helpers, core primitives (locks,
 *    strings, buffers), and targeted regression cases for non-trivial bug fixes.
 *  - Exclude: full daemon/socket/hardware integration tests, timing/sleep or
 *    flaky tests, wall-clock benchmarks, trivial getters, redundant vectors
 *    hitting the same branch, and large embedded blobs.
 *  - Filesystem & threads (exceptions only):
 *    * Disk I/O only when the public API requires a path; use `mkdtemp()`, keep
 *      fixtures tiny, never rely on CWD/repo paths, and clean up + restore
 *      modified `cfg.*` globals on every exit path.
 *    * `pthread` only for concurrency primitives themselves; keep thread and
 *      iteration counts small, check deterministic atomic invariants only, and
 *      join only threads that were created.
 *    * Expensive opt-in checks (e.g. `NCAM_TEST_SHA1_LARGE=1`) are rare
 *      exceptions and must stay skipped by default.
 *  - Hygiene: guard optional features with exact matching `#ifdef`s, leave zero
 *    leaks/UB/races under ASan/UBSan/TSan/Valgrind, compile cleanly under GCC
 *    and Clang, and report failures via `test_failf()` (never abort mid-suite).
 */
#include "globals.h"

#include "ncam-array.h"
#include "ncam-cache.h"
#include "ncam-lock.h"
#include "ncam-string.h"
#include "ncam-conf-chk.h"
#include "ncam-conf-mk.h"
#include "cscrypt/md5.h"
#include "cscrypt/sha1.h"
#include "cscrypt/sha256.h"
#include "cscrypt/mdc2.h"
#include "cscrypt/aes.h"
#include "cscrypt/fast_aes.h"
#include "cscrypt/des.h"
#include "cscrypt/idea.h"
#include "cscrypt/rc6.h"
#include "cscrypt/bn.h"
#include "ncam-aes.h"
#ifdef WEBIF
#include "ncam-net.h"
#include "module-webif-lib.h"
#include "module-webif-tpl.h"
#endif
#ifdef CW_CYCLE_CHECK
#include "module-cw-cycle-check.h"
#endif

/* Feature availability mirroring config.sh's CONFIG_LIB_* rules */
#if defined(WITH_SSL) || defined(WITH_LIBCRYPTO) || defined(MODULE_CCCAM)
#define TEST_HAS_SHA1 1
#endif
#if defined(READER_NAGRA_MERLIN) || defined(WITH_SIGNING)
#define TEST_HAS_SHA256 1
#endif
#ifdef READER_NAGRA_MERLIN
#define TEST_HAS_MDC2 1
#define TEST_HAS_FAST_AES 1
#endif
#if defined(READER_DRE) || defined(MODULE_SCAM) || defined(READER_VIACCESS) || \
    defined(READER_NAGRA) || defined(READER_NAGRA_MERLIN) || \
    defined(READER_VIDEOGUARD) || defined(READER_CONAX) || defined(READER_TONGFANG)
#define TEST_HAS_DES 1
#endif
#if defined(MODULE_CCCAM) || defined(READER_NAGRA) || defined(READER_NAGRA_MERLIN) || defined(READER_SECA)
#define TEST_HAS_IDEA 1
#endif
#ifdef MODULE_CCCAM
#define TEST_HAS_RC6 1
#endif
#if defined(WITH_SSL) || defined(WITH_LIBCRYPTO) || defined(READER_CONAX) || \
    defined(READER_CRYPTOWORKS) || defined(READER_NAGRA) || defined(READER_NAGRA_MERLIN)
#define TEST_HAS_BIGNUM 1
#endif

/* ========================================================================= */
/*  Shared test runner & reporting helpers                                   */
/* ========================================================================= */

static bool suite_line_open = false;

static void __attribute__((format(printf, 1, 2))) test_failf(const char *fmt, ...)
{
	va_list ap;
	if(suite_line_open)
	{
		printf("[FAIL]\n");
		suite_line_open = false;
	}
	printf("  FAIL: ");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
	fflush(stdout);
}

static int run_suite(const char *name, int (*fn)(void))
{
	printf("%-42s ", name);
	fflush(stdout);
	suite_line_open = true;
	int failures = fn();
	if(suite_line_open)
	{
		printf("%s\n", failures ? "[FAIL]" : "[OK]");
		suite_line_open = false;
	}
	else if(failures)
	{
		printf("  -> %d failure(s)\n", failures);
	}
	fflush(stdout);
	return failures;
}

static int hex_nibble(char c)
{
	if(c >= '0' && c <= '9') { return c - '0'; }
	if(c >= 'a' && c <= 'f') { return c - 'a' + 10; }
	if(c >= 'A' && c <= 'F') { return c - 'A' + 10; }
	return -1;
}

static int hex_decode(const char *hex, uint8_t *buf, size_t buf_sz)
{
	size_t n = 0;
	while(*hex)
	{
		int hi = hex_nibble(*hex++);
		if(hi < 0) { return -1; }
		int lo = hex_nibble(*hex++);
		if(lo < 0) { return -1; }
		if(n >= buf_sz) { return -1; }
		buf[n++] = (uint8_t)((hi << 4) | lo);
	}
	return (int)n;
}

static void hex_encode(const uint8_t *buf, size_t len, char *out)
{
	static const char digits[] = "0123456789abcdef";
	size_t i;
	for(i = 0; i < len; i++)
	{
		out[i * 2 + 0] = digits[(buf[i] >> 4) & 0xF];
		out[i * 2 + 1] = digits[(buf[i] >> 0) & 0xF];
	}
	out[len * 2] = '\0';
}

static bool hex_equal(const uint8_t *bin, size_t bin_len, const char *hex)
{
	char enc[2 * 256 + 1];
	if(bin_len > 256) { return false; }
	hex_encode(bin, bin_len, enc);
	return strcasecmp(enc, hex) == 0;
}

static void report_mismatch(const char *suite, const char *name,
							const uint8_t *got, size_t got_len,
							const char *expected_hex)
{
	char gothex[2 * 256 + 1];
	if(got_len > 256) { got_len = 256; }
	hex_encode(got, got_len, gothex);
	test_failf("%s [%s]: got %s, expected %s", suite, name, gothex, expected_hex);
}

/* ========================================================================= */
/*  Config parsers, formatters & core utilities                              */
/* ========================================================================= */

struct test_vec
{
	const char *in;  /* Input data */
	const char *out; /* Expected output data (NULL means expect in == out) */
};

typedef void  (CHK_FN)     (char *, void *);
typedef char *(MK_T_FN)    (void *);
typedef void  (CLEAR_FN)   (void *);
typedef bool  (CLONE_FN)   (void *, void *);
typedef bool  (HAS_DATA_FN)(void *);

struct test_type
{
	const char            *desc;
	void                  *data;
	void                  *data_c;
	size_t                 data_sz;
	CHK_FN                *chk_fn;
	MK_T_FN               *mk_t_fn;
	CLEAR_FN              *clear_fn;
	CLONE_FN              *clone_fn;
	HAS_DATA_FN           *has_data_fn;
	const struct test_vec *test_vec;
};

#define DEFINE_TEST_ADAPTERS(NAME, TYPE, NUM_FIELD) \
	static void chk_##NAME##_adapter(char *value, void *data)       { chk_##NAME(value, (TYPE *)data); } \
	static char *mk_t_##NAME##_adapter(void *data)                  { return mk_t_##NAME((TYPE *)data); } \
	static void clear_##NAME##_adapter(void *data)                  { NAME##_clear((TYPE *)data); } \
	static bool clone_##NAME##_adapter(void *src, void *dst)        { return NAME##_clone((TYPE *)src, (TYPE *)dst); } \
	static bool has_data_##NAME##_adapter(void *data)               { return ((TYPE *)data)->NUM_FIELD > 0; }

DEFINE_TEST_ADAPTERS(ecm_whitelist,     ECM_WHITELIST,     ewnum)
DEFINE_TEST_ADAPTERS(ecm_hdr_whitelist, ECM_HDR_WHITELIST, ehnum)
DEFINE_TEST_ADAPTERS(tuntab,            TUNTAB,            ttnum)
DEFINE_TEST_ADAPTERS(ftab,              FTAB,              nfilts)
DEFINE_TEST_ADAPTERS(caidvaluetab,      CAIDVALUETAB,      cvnum)
DEFINE_TEST_ADAPTERS(caidtab,           CAIDTAB,           ctnum)

#undef DEFINE_TEST_ADAPTERS

static int run_parser_test(struct test_type *t)
{
	int failures = 0;

	memset(t->data, 0, t->data_sz);
	memset(t->data_c, 0, t->data_sz);
	const struct test_vec *vec = t->test_vec;
	while(vec->in)
	{
		char *input_setting = cs_strdup(vec->in);
		t->chk_fn(input_setting, t->data);
		bool clone_required = t->has_data_fn(t->data);
		bool clone_ok = t->clone_fn(t->data, t->data_c);
		bool clone_failed = clone_required && !clone_ok;
		char *generated;
		if(clone_ok)
		{
			t->clear_fn(t->data);
			generated = t->mk_t_fn(t->data_c);
		}
		else
		{
			generated = t->mk_t_fn(t->data);
			t->clear_fn(t->data);
		}

		const char *expected = vec->out ? vec->out : vec->in;
		if(clone_failed)
		{
			test_failf("%s clone failed for input \"%s\"", t->desc, vec->in);
			failures++;
		}
		if(strcmp(expected, generated) != 0)
		{
			test_failf("%s input \"%s\": got \"%s\", expected \"%s\"",
					   t->desc, vec->in, generated, expected);
			failures++;
		}
		free_mk_t(generated);
		free(input_setting);
		vec++;
	}
	t->clear_fn(t->data_c);
	return failures;
}

static int run_config_parser_tests(void)
{
	int failures = 0;

	ECM_WHITELIST ecm_whitelist, ecm_whitelist_c;
	struct test_type ecm_whitelist_test =
	{
		.desc        = "ecmwhitelist",
		.data        = &ecm_whitelist,
		.data_c      = &ecm_whitelist_c,
		.data_sz     = sizeof(ecm_whitelist),
		.chk_fn      = &chk_ecm_whitelist_adapter,
		.mk_t_fn     = &mk_t_ecm_whitelist_adapter,
		.clear_fn    = &clear_ecm_whitelist_adapter,
		.clone_fn    = &clone_ecm_whitelist_adapter,
		.has_data_fn = &has_data_ecm_whitelist_adapter,
		.test_vec    = (const struct test_vec[])
		{
			{ .in = "0500@043800:70,6E,6C,66,7A,61,67,75,5D,6B;0600@070800:11,22,33,44,55,66;0700:AA,BB,CC,DD,EE;01,02,03,04;0123@456789:01,02,03,04" },
			{ .in = "0500@043800:70,6E,6C,66,7A,61,67,75,5D,6B" },
			{ .in = "0500@043800:70,6E,6C,66" },
			{ .in = "0500@043800:70,6E,6C" },
			{ .in = "0500@043800:70" },
			{ .in = "0500:81,82,83;0600:91" },
			{ .in = "0500:81,82" },
			{ .in = "0500:81" },
			{ .in = "@123456:81" },
			{ .in = "@123456:81;@000789:AA,BB,CC" },
			{ .in = "81" },
			{ .in = "81,82,83" },
			{ .in = "81,82,83,84" },
			{ .in = "0500@043800:70;0600@070800:11;0123@456789:01,02" },
			{ .in = "" },
			{ .in = "0500:81,32;0600:aa,bb", .out = "0500:81,32;0600:AA,BB" },
			{ .in = "500:1,2;60@77:a,b,z,,", .out = "0500:01,02;0060@000077:0A,0B" },
			{ .in = "@ff:81;@bb:11,22",      .out = "@0000FF:81;@0000BB:11,22" },
			{ .in = "@:81",                  .out = "81" },
			{ .in = "81;zzs;;;;;ab",         .out = "81,AB" },
			{ .in = ":@",                    .out = "" },
			{ .in = ",:,@,",                 .out = "" },
			{ .in = "@:",                    .out = "" },
			{ .in = "@:,,",                  .out = "" },
			{ .in = "@:;;;",                 .out = "" },
			{ .in = ",",                     .out = "" },
			{ .in = NULL },
		},
	};
	failures += run_parser_test(&ecm_whitelist_test);

	ECM_HDR_WHITELIST ecm_hdr_whitelist, ecm_hdr_whitelist_c;
	struct test_type ecm_hdr_whitelist_test =
	{
		.desc        = "ecmhdrwhitelist",
		.data        = &ecm_hdr_whitelist,
		.data_c      = &ecm_hdr_whitelist_c,
		.data_sz     = sizeof(ecm_hdr_whitelist),
		.chk_fn      = &chk_ecm_hdr_whitelist_adapter,
		.mk_t_fn     = &mk_t_ecm_hdr_whitelist_adapter,
		.clear_fn    = &clear_ecm_hdr_whitelist_adapter,
		.clone_fn    = &clone_ecm_hdr_whitelist_adapter,
		.has_data_fn = &has_data_ecm_hdr_whitelist_adapter,
		.test_vec    = (const struct test_vec[])
		{
			{ .in = "1830@123456:80308F078D,81308F078D;1702@007878:807090C7000000011010008712078400,817090C7000000011010008713078400" },
			{ .in = "1830:80308F078D,81308F078D;1702:807090C7000000011010008712078400,817090C7000000011010008713078400" },
			{ .in = "813061006A00075C00,803061006A00075C00" },
			{ .in = "813061006A00075C00" },
			{ .in = "1122334455667788991011121314151617182021222324252627282930", .out = "1122334455667788991011121314151617182021" },
			{ .in = "1122334455667788991011121314151617182021ABC", .out = "" },
			{ .in = "9999@999999:1122334455667788991011121314151617182021,2233334455667788991011121314151617182021;AAAA@BBBBBB:1122334455667788991011121314151617182021" },
			{ .in = "0500:81,82,83;0600:91" },
			{ .in = "0500:81,82" },
			{ .in = "0500:81" },
			{ .in = "@123456:81" },
			{ .in = "@123456:81;@000789:AA,BB,CC" },
			{ .in = "81" },
			{ .in = "81,82,83" },
			{ .in = "81,82,83,84" },
			{ .in = "0500@043800:70;0600@070800:11;0123@456789:01,02" },
			{ .in = "" },
			{ .in = "00,82,83" },
			{ .in = "0500:81,32;0600:aa,bb",                .out = "0500:81,32;0600:AA,BB" },
			{ .in = "@ff:81;@bb:11,22",                     .out = "@0000FF:81;@0000BB:11,22" },
			{ .in = "0500:,,,;0060@000077:,,;0700:,;0800",  .out = "0800" },
			{ .in = "@:81",                                 .out = "81" },
			{ .in = "81;zzs;;;;;ab",                        .out = "81,AB" },
			{ .in = "81,abc,ab",                            .out = "81,AB" },
			{ .in = "81,zz,ab",                             .out = "81,AB" },
			{ .in = "1830@123456:",                         .out = "" },
			{ .in = "500:1,2;60@77:a,b,z,,",                .out = "" },
			{ .in = ":@",                                   .out = "" },
			{ .in = ",:,@,",                                .out = "" },
			{ .in = "@:",                                   .out = "" },
			{ .in = "@:,,",                                 .out = "" },
			{ .in = "@:;;;",                                .out = "" },
			{ .in = ",",                                    .out = "" },
			{ .in = NULL },
		},
	};
	failures += run_parser_test(&ecm_hdr_whitelist_test);

	TUNTAB tuntab, tuntab_c;
	struct test_type tuntab_test =
	{
		.desc        = "tuntab",
		.data        = &tuntab,
		.data_c      = &tuntab_c,
		.data_sz     = sizeof(tuntab),
		.chk_fn      = &chk_tuntab_adapter,
		.mk_t_fn     = &mk_t_tuntab_adapter,
		.clear_fn    = &clear_tuntab_adapter,
		.clone_fn    = &clone_tuntab_adapter,
		.has_data_fn = &has_data_tuntab_adapter,
		.test_vec    = (const struct test_vec[])
		{
			{ .in = "1833.007A:1702,1833.007B:1702,1833.007C:1702,1833.007E:1702,1833.007F:1702,1833.0080:1702,1833.0081:1702,1833.0082:1702,1833.0083:1702,1833.0084:1702" },
			{ .in = "1833.007A:1702,1833.007B:1702,1833.007C:1702,1833.007E:1702" },
			{ .in = "1833.007A:1702" },
			{ .in = "" },
			{ .in = "1833.007A" },
			{ .in = "1833:1702",      .out = "" },
			{ .in = "1833",           .out = "" },
			{ .in = "zzzz.yyyy:tttt", .out = "" },
			{ .in = "zzzz.yyyy",      .out = "" },
			{ .in = ",",              .out = "" },
			{ .in = ".:",             .out = "" },
			{ .in = ":.,",            .out = "" },
			{ .in = NULL },
		},
	};
	failures += run_parser_test(&tuntab_test);

	FTAB ftab, ftab_c;
	struct test_type ftab_test =
	{
		.desc        = "ftab",
		.data        = &ftab,
		.data_c      = &ftab_c,
		.data_sz     = sizeof(ftab),
		.chk_fn      = &chk_ftab_adapter,
		.mk_t_fn     = &mk_t_ftab_adapter,
		.clear_fn    = &clear_ftab_adapter,
		.clone_fn    = &clone_ftab_adapter,
		.has_data_fn = &has_data_ftab_adapter,
		.test_vec    = (const struct test_vec[])
		{
			{ .in = "0100:123456,234567;0200:345678,456789" },
			{ .in = "183D:000000,005411" },
			{ .in = "183D:000000" },
			{ .in = "0100:000012" },
			{ .in = "0100:000012;0604:0000BA,000101,00010E,000141" },
			{ .in = "1234:234567;0010:345678,876543" },
			{ .in = "" },
			{ .in = "0200:eeee,tyut,1234", .out = "0200:00EEEE,001234" },
			{ .in = "0200:eeee,tyut",      .out = "0200:00EEEE" },
			{ .in = "1:0",                 .out = "0001:000000" },
			{ .in = "1:0,1,0",             .out = "0001:000000,000001,000000" },
			{ .in = "0:0",                 .out = "" },
			{ .in = "zzzz:",               .out = "" },
			{ .in = "yyyy:rrrr,qqqq",      .out = "" },
			{ .in = ",",                   .out = "" },
			{ .in = ",;,",                 .out = "" },
			{ .in = ";;;",                 .out = "" },
			{ .in = ".:",                  .out = "" },
			{ .in = ":.,",                 .out = "" },
			{ .in = ":;.,",                .out = "" },
			{ .in = ".:;,",                .out = "" },
			{ .in = NULL },
		},
	};
	failures += run_parser_test(&ftab_test);

	CAIDVALUETAB caidvaluetab, caidvaluetab_c;
	struct test_type caidvaluetab_test =
	{
		.desc        = "caidvaluetab",
		.data        = &caidvaluetab,
		.data_c      = &caidvaluetab_c,
		.data_sz     = sizeof(caidvaluetab),
		.chk_fn      = &chk_caidvaluetab_adapter,
		.mk_t_fn     = &mk_t_caidvaluetab_adapter,
		.clear_fn    = &clear_caidvaluetab_adapter,
		.clone_fn    = &clone_caidvaluetab_adapter,
		.has_data_fn = &has_data_caidvaluetab_adapter,
		.test_vec    = (const struct test_vec[])
		{
			{ .in = "0100:4,0200:3,0300:2,0400:1" },
			{ .in = "0100:4,02:3,03:2,04:1,0500:9999" },
			{ .in = "0100:4" },
			{ .in = "01:4" },
			{ .in = "" },
			{ .in = "0500:10000",          .out = "" },
			{ .in = "0200:eeee,tyut,1234", .out = "0200:0" },
			{ .in = "0200:eeee,tyut",      .out = "0200:0" },
			{ .in = "1:0",                 .out = "01:0" },
			{ .in = "1:0,1,0",             .out = "01:0" },
			{ .in = "0:0",                 .out = "" },
			{ .in = "zzzz:",               .out = "" },
			{ .in = "yyyy:rrrr,qqqq",      .out = "" },
			{ .in = ",",                   .out = "" },
			{ .in = ",:,",                 .out = "" },
			{ .in = ";:;",                 .out = "" },
			{ .in = ".:",                  .out = "" },
			{ .in = ":.,",                 .out = "" },
			{ .in = ":;.,",                .out = "" },
			{ .in = ".:;,",                .out = "" },
			{ .in = NULL },
		},
	};
	failures += run_parser_test(&caidvaluetab_test);

	CAIDTAB caidtab, caidtab_c;
	struct test_type caidtab_test =
	{
		.desc        = "caidtab",
		.data        = &caidtab,
		.data_c      = &caidtab_c,
		.data_sz     = sizeof(caidtab),
		.chk_fn      = &chk_caidtab_adapter,
		.mk_t_fn     = &mk_t_caidtab_adapter,
		.clear_fn    = &clear_caidtab_adapter,
		.clone_fn    = &clone_caidtab_adapter,
		.has_data_fn = &has_data_caidtab_adapter,
		.test_vec    = (const struct test_vec[])
		{
			{ .in = "0200&FFEE:0300" },
			{ .in = "0200&FF00:0300,0400&00FF:0500" },
			{ .in = "0200&FF00:0300,0400,0500:0600,0600&FF0F:1234" },
			{ .in = "0400&FF00:0500,0600" },
			{ .in = "0702,0722" },
			{ .in = "0702&FFDF" },
			{ .in = "0100" },
			{ .in = "01" },
			{ .in = "" },
			{ .in = "0500:10000",          .out = "0500" },
			{ .in = "1000&5FFFF5:0600",    .out = "1000&FFF5:0600" },
			{ .in = "10000:10000",         .out = "" },
			{ .in = "rrrr&zzzz:mmmm",      .out = "" },
			{ .in = "0:0",                 .out = "" },
			{ .in = "zzzz:",               .out = "" },
			{ .in = "yyyy:rrrr,qqqq",      .out = "" },
			{ .in = ",",                   .out = "" },
			{ .in = ",:,",                 .out = "" },
			{ .in = "&:&",                 .out = "" },
			{ .in = ".:",                  .out = "" },
			{ .in = ":.,",                 .out = "" },
			{ .in = ":&.,",                .out = "" },
			{ .in = ".:&,",                .out = "" },
			{ .in = NULL },
		},
	};
	failures += run_parser_test(&caidtab_test);

	return failures;
}

static int run_mk_t_tests(void)
{
	int failures = 0;
	struct s_auth acc;
	char *s;

	memset(&acc, 0, sizeof(acc));
	s = mk_t_allowedtimeframe(&acc);
	if(strcmp(s, "") != 0)
	{
		test_failf("unset allowedtimeframe returned \"%s\"", s);
		failures++;
	}
	free_mk_t(s);

	/* Set flag with empty bitmap must also free and return "" */
	acc.allowedtimeframe_set = 1;
	s = mk_t_allowedtimeframe(&acc);
	if(strcmp(s, "") != 0)
	{
		test_failf("empty-bitmap allowedtimeframe returned \"%s\"", s);
		failures++;
	}
	free_mk_t(s);

	/* Unknown high bit in allowedprotocols must not leak an empty buffer */
	acc.allowedprotocols = (1 << 14);
	s = mk_t_allowedprotocols(&acc);
	if(strcmp(s, "") != 0)
	{
		test_failf("unknown-bit allowedprotocols returned \"%s\"", s);
		failures++;
	}
	free_mk_t(s);

	return failures;
}

static int run_b2i_tests(void)
{
	int failures = 0;
	const uint8_t hi[] = { 0x93, 0xAB, 0xCD, 0xEF };
	const uint8_t ff[] = { 0xFF, 0xFF, 0xFF, 0xFF };

	if(b2i(4, NULL) != 0)            { test_failf("b2i(4, NULL) != 0"); failures++; }
	if(b2i(1, hi) != 0x93U)          { test_failf("b2i(1, hi) mismatch"); failures++; }
	if(b2i(2, hi) != 0x93ABU)        { test_failf("b2i(2, hi) mismatch"); failures++; }
	if(b2i(3, hi) != 0x93ABCDU)      { test_failf("b2i(3, hi) mismatch"); failures++; }
	if(b2i(4, hi) != 0x93ABCDEFU)    { test_failf("b2i(4, hi) mismatch"); failures++; }
	if(b2i(4, ff) != 0xFFFFFFFFU)    { test_failf("b2i(4, ff) mismatch"); failures++; }

	return failures;
}

static int run_random_bytes_tests(void)
{
	int failures = 0;
	static const uint32_t test_lens[] = { 1, 7, 8, 16, 32, 64, 255, 256, 257, 600 };
	uint8_t fill_a5[32];
	uint8_t a[32], b[32];
	size_t idx;

	memset(fill_a5, 0xA5, sizeof(fill_a5));

	/* NULL / zero-length boundary guards */
	get_random_bytes(NULL, 0);
	get_random_bytes(NULL, 16);
	if(get_secure_random_bytes(NULL, 0) || get_secure_random_bytes(NULL, 16))
	{
		test_failf("get_secure_random_bytes(NULL, ...) unexpectedly succeeded");
		failures++;
	}
	memset(a, 0xA5, sizeof(a));
	get_random_bytes(a, 0);
	if(!get_secure_random_bytes(a, 0) || memcmp(a, fill_a5, sizeof(a)) != 0)
	{
		test_failf("zero-length random call failed or modified buffer");
		failures++;
	}

	/* Works before and after get_random_bytes_init() */
	memset(a, 0xA5, sizeof(a));
	memset(b, 0xA5, sizeof(b));
	if(!get_secure_random_bytes(a, sizeof(a)))
	{
		test_failf("get_secure_random_bytes failed before init");
		failures++;
	}
	get_random_bytes_init();
	get_random_bytes(b, sizeof(b));
	if(memcmp(a, fill_a5, sizeof(a)) == 0 || memcmp(b, fill_a5, sizeof(b)) == 0)
	{
		test_failf("random output left buffer unchanged");
		failures++;
	}
	if(memcmp(a, b, sizeof(a)) == 0)
	{
		test_failf("consecutive 32-byte random outputs were identical");
		failures++;
	}

	/* Sentinel bounds across chunk boundaries (including > 256 bytes) */
	for(idx = 0; idx < ARRAY_SIZE(test_lens); idx++)
	{
		uint32_t len = test_lens[idx];
		uint8_t guarded[1 + 600 + 1];
		memset(guarded, 0xA5, sizeof(guarded));
		if(!get_secure_random_bytes(guarded + 1, len))
		{
			test_failf("get_secure_random_bytes(len=%u) failed", len);
			failures++;
			continue;
		}
		if(guarded[0] != 0xA5 || guarded[1 + len] != 0xA5)
		{
			test_failf("get_secure_random_bytes(len=%u) overwrote sentinel byte", len);
			failures++;
		}
		if(len >= 32 && (memcmp(guarded + 1, fill_a5, 32) == 0
			|| memcmp(guarded + 1 + len - 32, fill_a5, 32) == 0))
		{
			test_failf("get_secure_random_bytes(len=%u) left head or tail unchanged", len);
			failures++;
		}
		memset(guarded, 0x5A, sizeof(guarded));
		get_random_bytes(guarded + 1, len);
		if(guarded[0] != 0x5A || guarded[1 + len] != 0x5A)
		{
			test_failf("get_random_bytes(len=%u) overwrote sentinel byte", len);
			failures++;
		}
	}

	return failures;
}

#ifdef CW_CYCLE_CHECK
extern CS_MUTEX_LOCK cwcycle_lock;

static uint8_t test_checkcwcycle(struct s_client *cl, ECM_REQUEST *er, struct s_reader *rdr,
								 uint8_t *cw, int8_t rc, uint8_t cycletime_fr, uint8_t next_cw_cycle_fr)
{
#ifdef CS_CACHEEX_AIO
	return checkcwcycle(cl, er, rdr, cw, rc, cycletime_fr, next_cw_cycle_fr, 0);
#else
	return checkcwcycle(cl, er, rdr, cw, rc, cycletime_fr, next_cw_cycle_fr);
#endif
}

static int run_cwcycle_tests(void)
{
	int failures = 0;

	CAIDTAB saved_caidtab = cfg.cwcycle_check_caidtab;
	int8_t saved_enable = cfg.cwcycle_check_enable;
	int8_t saved_onbad = cfg.onbadcycle;
	int8_t saved_dropold = cfg.cwcycle_dropold;
	int32_t saved_maxlist = cfg.maxcyclelist;
	int32_t saved_keeptime = cfg.keepcycletime;
	int8_t saved_sensitive = cfg.cwcycle_sensitive;
	int8_t saved_usecwcfromce = cfg.cwcycle_usecwcfromce;
	uint32_t saved_ctimeout = cfg.ctimeout;
	uint32_t saved_ftimeout = cfg.ftimeout;

	cs_lock_create(__func__, &cwcycle_lock, "cwcycle_lock", 5000);

	char caids[] = "0D98";
	memset(&cfg.cwcycle_check_caidtab, 0, sizeof(cfg.cwcycle_check_caidtab));
	chk_caidtab(caids, &cfg.cwcycle_check_caidtab);
	cfg.cwcycle_check_enable = 1;
	cfg.onbadcycle = 1;
	cfg.cwcycle_dropold = 1;
	cfg.maxcyclelist = 500;
	cfg.keepcycletime = 15;
	cfg.cwcycle_sensitive = 4;
	cfg.ctimeout = CS_CLIENT_TIMEOUT;
	cfg.ftimeout = CS_CLIENT_TIMEOUT / 2;

	uint8_t cw1[16] = {
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x12
	};
	uint8_t cw2_same_cw0[16] = {
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98
	};
	time_t base_t = time(NULL) - 120;

	/* 1. New entry with cwcycle_usecwcfromce=0 and CacheEX cycle hints -> cwc LEARN, no OK count */
	{
		struct s_auth acc;
		struct s_client cl;
		ECM_REQUEST er;
		memset(&acc, 0, sizeof(acc));
		memset(&cl, 0, sizeof(cl));
		memset(&er, 0, sizeof(er));
		snprintf(acc.usr, sizeof(acc.usr), "cwc_test_user");
		cl.typ = 'c';
		cl.account = &acc;

		er.caid = 0x0D98;
		er.prid = 0x000004;
		er.srvid = 0x1331;
		er.ecm[0] = 0x80;
		er.ecmlen = 0x80;
		er.ecmd5[0] = 0x01;
		er.tps.time = base_t;

		cfg.cwcycle_usecwcfromce = 0;
		uint8_t ok = test_checkcwcycle(&cl, &er, NULL, cw1, E_FOUND, 10, 0);
		if(!ok || strcmp(er.cwc_msg_log, "cwc LEARN") != 0
			|| cl.cwcycledok != 0 || cl.cwcycledchecked != 0
			|| acc.cwcycledok != 0 || acc.cwcycledchecked != 0)
		{
			test_failf("new entry cwcycle_usecwcfromce=0: ok=%u log='%s' cl=%d/%d acc=%d/%d",
					   ok, er.cwc_msg_log, cl.cwcycledok, cl.cwcycledchecked,
					   acc.cwcycledok, acc.cwcycledchecked);
			failures++;
		}
	}

	/* 2. New entry with cwcycle_usecwcfromce=1 and CacheEX cycle hints -> cwc OK(CE), Stage 3 active */
	{
		struct s_auth acc;
		struct s_client cl;
		ECM_REQUEST er;
		memset(&acc, 0, sizeof(acc));
		memset(&cl, 0, sizeof(cl));
		memset(&er, 0, sizeof(er));
		snprintf(acc.usr, sizeof(acc.usr), "cwc_test_user");
		cl.typ = 'c';
		cl.account = &acc;

		er.caid = 0x0D98;
		er.prid = 0x000004;
		er.srvid = 0x1332;
		er.ecm[0] = 0x80;
		er.ecmlen = 0x80;
		er.ecmd5[0] = 0x02;
		er.tps.time = base_t;

		cfg.cwcycle_usecwcfromce = 1;
		uint8_t ok = test_checkcwcycle(&cl, &er, NULL, cw1, E_FOUND, 10, 0);
		if(!ok || strcmp(er.cwc_msg_log, "cwc OK(CE)") != 0
			|| cl.cwcycledok != 1 || cl.cwcycledchecked != 1
			|| acc.cwcycledok != 1 || acc.cwcycledchecked != 1)
		{
			test_failf("new entry cwcycle_usecwcfromce=1: ok=%u log='%s' cl=%d/%d acc=%d/%d",
					   ok, er.cwc_msg_log, cl.cwcycledok, cl.cwcycledchecked,
					   acc.cwcycledok, acc.cwcycledchecked);
			failures++;
		}

		/* Subsequent CW matching CW0 (nextcyclecw=0) verifies Stage 3 was activated */
		er.ecmd5[0] = 0x03;
		er.tps.time = base_t + 10;
		er.cwc_msg_log[0] = '\0';
		cfg.cwcycle_usecwcfromce = 0;
		ok = test_checkcwcycle(&cl, &er, NULL, cw2_same_cw0, E_FOUND, 0, 2);
		if(!ok || strcmp(er.cwc_msg_log, "cwc OK") != 0
			|| cl.cwcycledok != 2 || cl.cwcycledchecked != 2
			|| acc.cwcycledok != 2 || acc.cwcycledchecked != 2)
		{
			test_failf("stage 3 follow-up after CE seed: ok=%u log='%s' cl=%d/%d acc=%d/%d",
					   ok, er.cwc_msg_log, cl.cwcycledok, cl.cwcycledchecked,
					   acc.cwcycledok, acc.cwcycledchecked);
			failures++;
		}
	}

	cfg.keepcycletime = 0;
	cleanupcwcycle();
	caidtab_clear(&cfg.cwcycle_check_caidtab);
	cfg.cwcycle_check_caidtab = saved_caidtab;
	cfg.cwcycle_check_enable = saved_enable;
	cfg.onbadcycle = saved_onbad;
	cfg.cwcycle_dropold = saved_dropold;
	cfg.maxcyclelist = saved_maxlist;
	cfg.keepcycletime = saved_keeptime;
	cfg.cwcycle_sensitive = saved_sensitive;
	cfg.cwcycle_usecwcfromce = saved_usecwcfromce;
	cfg.ctimeout = saved_ctimeout;
	cfg.ftimeout = saved_ftimeout;
	cs_lock_destroy(__func__, &cwcycle_lock);

	return failures;
}
#endif /* CW_CYCLE_CHECK */

static int run_cache_tests(void)
{
	int failures = 0;

	int32_t saved_max_cache_time = cfg.max_cache_time;
#ifdef CW_CYCLE_CHECK
	int8_t saved_cwc_enable = cfg.cwcycle_check_enable;
#endif
#ifdef CS_CACHEEX
	struct s_client dummy_first_client;
	memset(&dummy_first_client, 0, sizeof(dummy_first_client));
	struct s_client *saved_first_client = first_client;
	struct s_reader *saved_first_active_reader = first_active_reader;
	cs_lock_create(__func__, &clientlist_lock, "clientlist_lock", 5000);
	cs_lock_create(__func__, &readerlist_lock, "readerlist_lock", 5000);
	first_client = &dummy_first_client;
	first_active_reader = NULL;
#endif
#ifdef CS_CACHEEX_AIO
	uint8_t saved_lg_only = cfg.cacheex_localgenerated_only;
	cfg.cacheex_localgenerated_only = 0;
#endif

	cfg.max_cache_time = 15;
#ifdef CW_CYCLE_CHECK
	cfg.cwcycle_check_enable = 0;
#endif

	init_cache();

	uint8_t cw[16] = {
		0x10, 0x20, 0x30, 0x60, 0x40, 0x50, 0x60, 0xF0,
		0x11, 0x22, 0x33, 0x66, 0x44, 0x55, 0x66, 0xFF
	};

	struct s_auth peer_acc;
	struct s_client peer, cl;
	ECM_REQUEST in, req;
	memset(&peer_acc, 0, sizeof(peer_acc));
	memset(&peer, 0, sizeof(peer));
	memset(&cl, 0, sizeof(cl));
	memset(&in, 0, sizeof(in));
	memset(&req, 0, sizeof(req));

	snprintf(peer_acc.usr, sizeof(peer_acc.usr), "cache_test_peer");
	peer.typ = 'c';
	peer.account = &peer_acc;
	peer.grp = 0x04;

	in.rc = E_CACHEEX;
	in.caid = 0x1830;
	in.prid = 0x003411;
	in.srvid = 0x0011;
	in.grp = 0x04;
	in.csp_hash = 0x12345678U;
	in.ecm[0] = 0x80;
	in.cacheex_src = &peer;
	memcpy(in.cw, cw, sizeof(cw));

	add_cache(&in);

	/* Lookup with distinct req metadata to ensure check_cache() copies cw metadata */
	req.caid = 0x1843;
	req.prid = 0x000000;
	req.srvid = 0x006F;
	req.csp_hash = 0x12345678U;
	req.ecm[0] = 0x80;
	cl.grp = 0x04;

	ECM_REQUEST *ecm = check_cache(&req, &cl);
	if(!ecm)
	{
		test_failf("check_cache() returned NULL for matching csp_hash/grp");
		failures++;
	}
	else
	{
		if(ecm->caid != 0x1830 || ecm->prid != 0x003411 || ecm->srvid != 0x0011)
		{
			test_failf("check_cache() metadata mismatch: got %04X:%06X:%04X, expected 1830:003411:0011",
					   ecm->caid, ecm->prid, ecm->srvid);
			failures++;
		}
		if(ecm->grp != 0x04 || ecm->cacheex_src != &peer || memcmp(ecm->cw, cw, sizeof(cw)) != 0)
		{
			test_failf("check_cache() payload/source mismatch (grp=%" PRIu64 " src=%p)",
					   (uint64_t)ecm->grp, (void *)ecm->cacheex_src);
			failures++;
		}
		NULLFREE(ecm);
	}

	/* Non-matching client group must not see cached entry */
	cl.grp = 0x08;
	ecm = check_cache(&req, &cl);
	if(ecm)
	{
		test_failf("check_cache() leaked entry to unrelated group");
		NULLFREE(ecm);
		failures++;
	}

	free_cache();

	cfg.max_cache_time = saved_max_cache_time;
#ifdef CW_CYCLE_CHECK
	cfg.cwcycle_check_enable = saved_cwc_enable;
#endif
#ifdef CS_CACHEEX_AIO
	cfg.cacheex_localgenerated_only = saved_lg_only;
#endif
#ifdef CS_CACHEEX
	first_client = saved_first_client;
	first_active_reader = saved_first_active_reader;
	cs_lock_destroy(__func__, &readerlist_lock);
	cs_lock_destroy(__func__, &clientlist_lock);
#endif
	return failures;
}

/* ========================================================================= */
/*  Concurrency primitives (CS_MUTEX_LOCK rwlock)                            */
/* ========================================================================= */

struct rwlock_test_ctx
{
	CS_MUTEX_LOCK lock;
	int32_t active_readers;
	int32_t active_writers;
	int32_t violations;
	uint64_t shared_a;
	uint64_t shared_b;
};

static void *rwlock_test_reader(void *arg)
{
	struct rwlock_test_ctx *ctx = (struct rwlock_test_ctx *)arg;
	int32_t i;
	for(i = 0; i < 400; i++)
	{
		cs_readlock(__func__, &ctx->lock);
		__atomic_fetch_add(&ctx->active_readers, 1, __ATOMIC_SEQ_CST);
		if(__atomic_load_n(&ctx->active_writers, __ATOMIC_SEQ_CST) != 0)
			{ __atomic_fetch_add(&ctx->violations, 1, __ATOMIC_SEQ_CST); }
		if(ctx->shared_a != ctx->shared_b)
			{ __atomic_fetch_add(&ctx->violations, 1, __ATOMIC_SEQ_CST); }
		sched_yield();
		__atomic_fetch_sub(&ctx->active_readers, 1, __ATOMIC_SEQ_CST);
		cs_readunlock(__func__, &ctx->lock);
	}
	return NULL;
}

static void *rwlock_test_writer(void *arg)
{
	struct rwlock_test_ctx *ctx = (struct rwlock_test_ctx *)arg;
	int32_t i;
	for(i = 0; i < 200; i++)
	{
		if(i & 1) { cs_writelock_nolog(__func__, &ctx->lock); }
		else      { cs_writelock(__func__, &ctx->lock); }

		int32_t w = __atomic_add_fetch(&ctx->active_writers, 1, __ATOMIC_SEQ_CST);
		int32_t r = __atomic_load_n(&ctx->active_readers, __ATOMIC_SEQ_CST);
		if(w != 1 || r != 0)
			{ __atomic_fetch_add(&ctx->violations, 1, __ATOMIC_SEQ_CST); }

		ctx->shared_a++;
		sched_yield();
		ctx->shared_b++;
		if(ctx->shared_a != ctx->shared_b)
			{ __atomic_fetch_add(&ctx->violations, 1, __ATOMIC_SEQ_CST); }

		__atomic_fetch_sub(&ctx->active_writers, 1, __ATOMIC_SEQ_CST);
		if(i & 1) { cs_writeunlock_nolog(__func__, &ctx->lock); }
		else      { cs_writeunlock(__func__, &ctx->lock); }
	}
	return NULL;
}

static int run_rwlock_tests(void)
{
	int failures = 0;
	struct rwlock_test_ctx ctx;
	memset(&ctx, 0, sizeof(ctx));
	cs_lock_create(__func__, &ctx.lock, "test_rwlock", 5000);

	/* Try-lock semantics */
	if(cs_try_readlock(__func__, &ctx.lock) != 0)  { test_failf("try_readlock #1 failed"); failures++; }
	if(cs_try_readlock(__func__, &ctx.lock) != 0)  { test_failf("try_readlock #2 failed"); failures++; }
	if(cs_try_writelock(__func__, &ctx.lock) == 0) { test_failf("try_writelock succeeded with 2 readers"); failures++; }
	cs_readunlock(__func__, &ctx.lock);
	if(cs_try_writelock(__func__, &ctx.lock) == 0) { test_failf("try_writelock succeeded with 1 reader"); failures++; }
	cs_readunlock(__func__, &ctx.lock);

	if(cs_try_writelock(__func__, &ctx.lock) != 0) { test_failf("try_writelock failed when unlocked"); failures++; }
	if(cs_try_readlock(__func__, &ctx.lock) == 0)  { test_failf("try_readlock succeeded under writer"); failures++; }
	if(cs_try_writelock(__func__, &ctx.lock) == 0) { test_failf("nested try_writelock succeeded"); failures++; }
	cs_writeunlock(__func__, &ctx.lock);

	/* Bounded concurrent readers + writers invariant check */
	pthread_t readers[4], writers[4];
	bool reader_ok[4] = { false, false, false, false };
	bool writer_ok[4] = { false, false, false, false };
	uint64_t expected_writes = 0;
	int32_t i;

	for(i = 0; i < 4; i++)
	{
		if(pthread_create(&readers[i], NULL, rwlock_test_reader, &ctx) == 0)
			{ reader_ok[i] = true; }
		else
			{ test_failf("pthread_create reader %d failed", i); failures++; }

		if(pthread_create(&writers[i], NULL, rwlock_test_writer, &ctx) == 0)
			{ writer_ok[i] = true; expected_writes += 200; }
		else
			{ test_failf("pthread_create writer %d failed", i); failures++; }
	}
	for(i = 0; i < 4; i++)
	{
		if(reader_ok[i]) { pthread_join(readers[i], NULL); }
		if(writer_ok[i]) { pthread_join(writers[i], NULL); }
	}

	if(ctx.violations != 0 || ctx.shared_a != expected_writes || ctx.shared_b != expected_writes)
	{
		test_failf("violations=%d shared_a=%" PRIu64 " shared_b=%" PRIu64 " expected=%" PRIu64,
				   ctx.violations, ctx.shared_a, ctx.shared_b, expected_writes);
		failures++;
	}

	cs_lock_destroy(__func__, &ctx.lock);
	return failures;
}

/* ========================================================================= */
/*  Crypto: hashes (MD5, SHA1, SHA256, MDC2)                                 */
/* ========================================================================= */

struct hash_vec
{
	const char *name;
	const char *input;
	size_t      input_rep; /* 0 or 1 = single */
	const char *expected;
};

static uint8_t *materialize_hash_input(const struct hash_vec *v, size_t *out_len)
{
	size_t il = strlen(v->input);
	size_t rep = v->input_rep ? v->input_rep : 1;
	size_t total = il * rep;
	uint8_t *in = calloc(1, total + 1);
	if(in)
	{
		size_t i;
		for(i = 0; i < rep; i++) { memcpy(in + i * il, v->input, il); }
	}
	*out_len = total;
	return in;
}

/* RFC 1321 Appendix A.5 */
static int run_md5_tests(void)
{
	static const struct hash_vec vec[] = {
		{ "empty",      "",                                                              0, "d41d8cd98f00b204e9800998ecf8427e" },
		{ "a",          "a",                                                             0, "0cc175b9c0f1b6a831c399e269772661" },
		{ "abc",        "abc",                                                           0, "900150983cd24fb0d6963f7d28e17f72" },
		{ "msgdigest",  "message digest",                                                0, "f96b697d7cb7938d525a2f31aaf161d0" },
		{ "alphabet",   "abcdefghijklmnopqrstuvwxyz",                                    0, "c3fcd3d76192e4007dfb496cca67e13b" },
		{ "alphanum62", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 0, "d174ab98d277d9f5a5611c2c9f419d9f" },
		{ "8x10digits", "1234567890",                                                    8, "57edf4a22be3c955ac49da2e2107b67a" },
		{ NULL, NULL, 0, NULL }
	};
	int failures = 0;
	const struct hash_vec *v;
	for(v = vec; v->name; v++)
	{
		size_t total;
		uint8_t *in = materialize_hash_input(v, &total);
		if(!in) { test_failf("MD5 alloc failed"); return failures + 1; }
		uint8_t md[16];
		MD5(in, total, md);
		free(in);
		if(!hex_equal(md, 16, v->expected))
			{ report_mismatch("MD5", v->name, md, 16, v->expected); failures++; }
	}
	/* __md5_crypt ($1$): verified via `openssl passwd -1 -salt 12345678 password` */
	char out[64];
	__md5_crypt("password", "$1$12345678", out);
	if(strcmp(out, "$1$12345678$o2n/JiO/h5VviOInWJ4OQ/") != 0)
	{
		test_failf("__md5_crypt got '%s', expected '$1$12345678$o2n/JiO/h5VviOInWJ4OQ/'", out);
		failures++;
	}
	return failures;
}

#ifdef TEST_HAS_SHA1
/* FIPS 180-1 oneshot + streaming split */
static int run_sha1_tests(void)
{
	static const struct hash_vec vec[] = {
		{ "empty",  "",                                                         0, "da39a3ee5e6b4b0d3255bfef95601890afd80709" },
		{ "abc",    "abc",                                                      0, "a9993e364706816aba3e25717850c26c9cd0d89d" },
		{ "448bit", "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 0, "84983e441c3bd26ebaae4aa1f95129e5e54670f1" },
		{ "fox",    "The quick brown fox jumps over the lazy dog",              0, "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12" },
		{ "1M_a",   "a",                                                  1000000, "34aa973cd4c4daa4f61eeb2bdbad27316534016f" },
		{ NULL, NULL, 0, NULL }
	};
	int failures = 0;
	const struct hash_vec *v;
	for(v = vec; v->name; v++)
	{
		size_t total;
		uint8_t *in = materialize_hash_input(v, &total);
		if(!in) { test_failf("SHA1 alloc failed"); return failures + 1; }
		uint8_t md1[20], md2[20];
		SHA_CTX c;

		SHA1_Init(&c);
		if(total) { SHA1_Update(&c, in, total); }
		SHA1_Final(md1, &c);

		SHA1_Init(&c);
		if(total > 0)
		{
			SHA1_Update(&c, in, 1);
			if(total > 1) { SHA1_Update(&c, in + 1, total - 1); }
		}
		SHA1_Final(md2, &c);
		free(in);

		if(!hex_equal(md1, 20, v->expected))
			{ report_mismatch("SHA1 oneshot", v->name, md1, 20, v->expected); failures++; }
		if(!hex_equal(md2, 20, v->expected))
			{ report_mismatch("SHA1 streaming", v->name, md2, 20, v->expected); failures++; }
	}
	return failures;
}

static int run_sha1_input_tests(void)
{
	static const size_t sizes[]  = { 0, 1, 55, 56, 57, 63, 64, 65, 127, 128, 129, 255 };
	static const size_t chunks[] = { 1, 7, 63, 64, 65, 255 };
	union { uint32_t align; uint8_t bytes[259]; } input;
	uint8_t saved[sizeof(input.bytes)], expected[20], got[20];
	int failures = 0;
	size_t i, offset, n, c, prefix;

	for(i = 0; i < sizeof(saved); i++) { saved[i] = (uint8_t)(i * 37 + 11); }
	for(offset = 1; offset <= 3; offset++)
	{
		for(n = 0; n < ARRAY_SIZE(sizes); n++)
		{
			SHA_CTX reference;
			SHA1_Init(&reference);
			for(i = 0; i < sizes[n]; i++) { SHA1_Update(&reference, saved + offset + i, 1); }
			SHA1_Final(expected, &reference);
			for(c = 0; c < ARRAY_SIZE(chunks); c++)
			{
				for(prefix = 0; prefix <= 1 && prefix <= sizes[n]; prefix++)
				{
					SHA_CTX context;
					memcpy(input.bytes, saved, sizeof(saved));
					SHA1_Init(&context);
					if(prefix) { SHA1_Update(&context, input.bytes + offset, prefix); }
					size_t pos = prefix;
					while(pos < sizes[n])
					{
						size_t count = sizes[n] - pos;
						if(count > chunks[c]) { count = chunks[c]; }
						SHA1_Update(&context, input.bytes + offset + pos, count);
						pos += count;
					}
					SHA1_Final(got, &context);
					if(memcmp(expected, got, sizeof(got)) || memcmp(input.bytes, saved, sizeof(saved)))
					{
						test_failf("SHA1 input preservation offset=%zu size=%zu chunk=%zu prefix=%zu",
								   offset, sizes[n], chunks[c], prefix);
						failures++;
					}
				}
			}
		}
	}

	/* Const storage also catches writes on hosts that map it read-only. */
	static const uint8_t readonly[] =
		"0123456789abcdef0123456789abcdef0123456789abcdef"
		"0123456789abcdef0123456789abcdef0123456789abcdef"
		"0123456789abcdef0123456789abcdef0123456789abcdef";
	SHA_CTX context, reference;
	SHA1_Init(&reference);
	for(i = 0; i < 128; i++) { SHA1_Update(&reference, readonly + 1 + i, 1); }
	SHA1_Final(expected, &reference);
	SHA1_Init(&context);
	SHA1_Update(&context, readonly + 1, 128);
	SHA1_Final(got, &context);
	if(memcmp(expected, got, sizeof(got)) != 0)
		{ test_failf("SHA1 const unaligned input mismatch"); failures++; }

#if !defined(WITH_SSL) && !defined(WITH_LIBCRYPTO)
	SHA1_Init(&reference);
	SHA1_Update(&reference, readonly + 1, 64);
	SHA1_Init(&context);
	SHA1_Transform(context.state, readonly + 1);
	if(memcmp(reference.state, context.state, sizeof(context.state)) != 0)
		{ test_failf("SHA1 direct transform of const unaligned input mismatch"); failures++; }
#endif
	return failures;
}

#if !defined(WITH_SSL) && !defined(WITH_LIBCRYPTO)
static int run_sha1_length_tests(void)
{
	int failures = 0;
	SHA_CTX context, before;
	const uint8_t byte = 0;
	size_t prefix, i;

	memset(&context, 0xa5, sizeof(context));
	SHA1_Init(&context);
	for(prefix = 0; prefix < 2; prefix++)
	{
		memcpy(&before, &context, sizeof(context));
		SHA1_Update(&context, NULL, 0);
		if(memcmp(&context, &before, sizeof(context)) != 0)
			{ test_failf("SHA1 NULL/zero update modified state (prefix=%zu)", prefix); failures++; }
		SHA1_Update(&context, &byte, 1);
	}

	const uint32_t high[] = { 7, UINT32_MAX };
	for(i = 0; i < ARRAY_SIZE(high); i++)
	{
		memset(&context, 0, sizeof(context));
		SHA1_Init(&context);
		context.count[0] = UINT32_C(0xfffffff8);
		context.count[1] = high[i];
		SHA1_Update(&context, &byte, 1);
		if(context.count[0] != 0 || context.count[1] != (uint32_t)(high[i] + 1))
			{ test_failf("SHA1 bit-count carry failed for high=%" PRIu32, high[i]); failures++; }
	}

	/* Optional 512 MiB regression check (documented in README.build) */
	const char *large = getenv("NCAM_TEST_SHA1_LARGE");
	if(!large || strcmp(large, "1") != 0) { return failures; }

	const size_t size = (size_t)512 * 1024 * 1024;
	uint8_t *data = malloc(size + 1);
	if(!data) { test_failf("SHA1 512 MiB allocation failed"); return failures + 1; }
	static const char *expected[] = {
		"5b088492c9f4778f409b7ae61477dec124c99033",
		"3e1bb536d18494c32e66ef9f479d65bbe0d863de"
	};
	size_t extra;
	for(extra = 0; extra < 2; extra++)
	{
		uint8_t digest[SHA_DIGEST_LENGTH];
		memset(data, 0, size + extra);
		SHA1_Init(&context);
		SHA1_Update(&context, data, size + extra);
		if(context.count[0] != extra * 8 || context.count[1] != 1)
			{ test_failf("SHA1 512 MiB + %zu bit-count mismatch", extra); failures++; }
		SHA1_Final(digest, &context);
		if(!hex_equal(digest, sizeof(digest), expected[extra]))
			{ report_mismatch("SHA1 large", extra ? "512M+1" : "512M", digest, sizeof(digest), expected[extra]); failures++; }
	}
	free(data);
	return failures;
}
#endif
#endif /* TEST_HAS_SHA1 */

#ifdef TEST_HAS_SHA256
/* NIST FIPS 180-2 */
static int run_sha256_tests(void)
{
	static const struct hash_vec vec[] = {
		{ "empty",  "",                                                         0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
		{ "abc",    "abc",                                                      0, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
		{ "448bit", "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 0, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
		{ "1M_a",   "a",                                                  1000000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0" },
		{ NULL, NULL, 0, NULL }
	};
	int failures = 0;
	const struct hash_vec *v;
	for(v = vec; v->name; v++)
	{
		size_t total;
		uint8_t *in = materialize_hash_input(v, &total);
		if(!in) { test_failf("SHA256 alloc failed"); return failures + 1; }
		uint8_t md[32];
		mbedtls_sha256_context c;
		mbedtls_sha256_init(&c);
		mbedtls_sha256_starts(&c, 0);
		if(total > 1)
		{
			mbedtls_sha256_update(&c, in, total / 2);
			mbedtls_sha256_update(&c, in + total / 2, total - total / 2);
		}
		else if(total == 1)
		{
			mbedtls_sha256_update(&c, in, 1);
		}
		mbedtls_sha256_finish(&c, md);
		mbedtls_sha256_free(&c);
		free(in);

		if(!hex_equal(md, 32, v->expected))
			{ report_mismatch("SHA256", v->name, md, 32, v->expected); failures++; }
	}
	return failures;
}
#endif /* TEST_HAS_SHA256 */

#ifdef TEST_HAS_MDC2
static int run_mdc2_tests(void)
{
	int failures = 0;
	MDC2_CTX c;
	uint8_t md[MDC2_DIGEST_LENGTH];
	const char *msg = "Now is the time for all ";
	const char *kat = "42e50cd224baceba760bdd2bd409281a";

	MDC2_Init(&c);
	MDC2_Final(md, &c);
	if(!hex_equal(md, MDC2_DIGEST_LENGTH, "52525252525252522525252525252525"))
		{ report_mismatch("MDC2", "empty", md, MDC2_DIGEST_LENGTH, "52525252525252522525252525252525"); failures++; }

	MDC2_Init(&c);
	MDC2_Update(&c, (const unsigned char *)msg, strlen(msg));
	MDC2_Final(md, &c);
	if(!hex_equal(md, MDC2_DIGEST_LENGTH, kat))
		{ report_mismatch("MDC2", "oneshot", md, MDC2_DIGEST_LENGTH, kat); failures++; }

	MDC2_Init(&c);
	MDC2_Update(&c, (const unsigned char *)msg, 5);
	MDC2_Update(&c, (const unsigned char *)msg + 5, strlen(msg) - 5);
	MDC2_Final(md, &c);
	if(!hex_equal(md, MDC2_DIGEST_LENGTH, kat))
		{ report_mismatch("MDC2", "streaming", md, MDC2_DIGEST_LENGTH, kat); failures++; }

	return failures;
}
#endif

/* ========================================================================= */
/*  Crypto: AES (ECB, CBC, AesCtx, void* wrappers, Viaccess key list)        */
/* ========================================================================= */

/* Shared NIST SP 800-38A vectors */
#define NIST_AES128_KEY      "2b7e151628aed2a6abf7158809cf4f3c"
#define NIST_AES192_KEY      "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"
#define NIST_AES256_KEY      "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"
#define NIST_AES_CBC_IV      "000102030405060708090a0b0c0d0e0f"
#define NIST_AES_PT1         "6bc1bee22e409f96e93d7e117393172a"
#define NIST_AES_PT2         "ae2d8a571e03ac9c9eb76fac45af8e51"
#define NIST_AES_PT4         NIST_AES_PT1 NIST_AES_PT2 \
                             "30c81c46a35ce411e5fbc1191a0a52ef" \
                             "f69f2445df4f9b17ad2b417be66c3710"
#define NIST_AES128_ECB_CT1  "3ad77bb40d7a3660a89ecaf32466ef97"
#define NIST_AES128_ECB_CT2  "f5d3d58503b9699de785895a96fdbaaf"
#define NIST_AES128_CBC_CT2  "7649abac8119b246cee98e9b12e9197d" \
                             "5086cb9b507219ee95db113a917678b2"
#define NIST_AES128_CBC_CT4  NIST_AES128_CBC_CT2 \
                             "73bed6b8e3c1743b7116e69e22229516" \
                             "3ff1caa1681fac09120eca307586e1a7"

struct aes_vec
{
	const char *name;
	const char *key_hex;
	const char *iv_hex;
	const char *pt_hex;
	const char *ct_hex;
};

static int aes_key_bits_from_hex(const char *hex)
{
	size_t n = strlen(hex) / 2;
	if(n == 16) { return 128; }
	if(n == 24) { return 192; }
	if(n == 32) { return 256; }
	return -1;
}

static int run_aes_tests(void)
{
	int failures = 0;

	/* 1. AES_encrypt / AES_decrypt (ECB: 128/192/256-bit) */
	static const struct aes_vec ecb_vec[] = {
		{ "AES128-ECB blk1", NIST_AES128_KEY, NULL, NIST_AES_PT1, NIST_AES128_ECB_CT1 },
		{ "AES128-ECB blk2", NIST_AES128_KEY, NULL, NIST_AES_PT2, NIST_AES128_ECB_CT2 },
		{ "AES192-ECB F.1.3", NIST_AES192_KEY, NULL, NIST_AES_PT1, "bd334f1d6e45f25ff712a214571fa5cc" },
		{ "AES256-ECB blk1", NIST_AES256_KEY, NULL, NIST_AES_PT1, "f3eed1bdb5d2a03c064b5a7e3db181f8" },
		{ NULL, NULL, NULL, NULL, NULL }
	};
	const struct aes_vec *v;
	for(v = ecb_vec; v->name; v++)
	{
		int bits = aes_key_bits_from_hex(v->key_hex);
		uint8_t key[32], pt[16], expct[16], got[16];
		AES_KEY ek, dk;
		hex_decode(v->key_hex, key, sizeof(key));
		hex_decode(v->pt_hex, pt, sizeof(pt));
		hex_decode(v->ct_hex, expct, sizeof(expct));

		AES_set_encrypt_key(key, bits, &ek);
		AES_encrypt(pt, got, &ek);
		if(memcmp(got, expct, 16) != 0)
			{ report_mismatch("AES-ECB enc", v->name, got, 16, v->ct_hex); failures++; }

		AES_set_decrypt_key(key, bits, &dk);
		AES_decrypt(expct, got, &dk);
		if(memcmp(got, pt, 16) != 0)
			{ report_mismatch("AES-ECB dec", v->name, got, 16, v->pt_hex); failures++; }
	}

	/* 2. AES_cbc_encrypt: single & chunked IV chaining for both encrypt and decrypt */
	static const struct aes_vec cbc_vec[] = {
		{ "AES128-CBC F.2.1", NIST_AES128_KEY, NIST_AES_CBC_IV, NIST_AES_PT4, NIST_AES128_CBC_CT4 },
		{ "AES256-CBC F.2.5", NIST_AES256_KEY, NIST_AES_CBC_IV, NIST_AES_PT1, "f58c4c04d6e5f1ba779eabfb5f7bfbd6" },
		{ NULL, NULL, NULL, NULL, NULL }
	};
	for(v = cbc_vec; v->name; v++)
	{
		int bits = aes_key_bits_from_hex(v->key_hex);
		size_t len = strlen(v->pt_hex) / 2, off;
		uint8_t key[32], iv[16], iv_work[16], pt[64], expct[64], got[64];
		AES_KEY ek, dk;
		hex_decode(v->key_hex, key, sizeof(key));
		hex_decode(v->iv_hex, iv, sizeof(iv));
		hex_decode(v->pt_hex, pt, sizeof(pt));
		hex_decode(v->ct_hex, expct, sizeof(expct));

		AES_set_encrypt_key(key, bits, &ek);
		AES_set_decrypt_key(key, bits, &dk);

		memcpy(iv_work, iv, 16);
		AES_cbc_encrypt(pt, got, len, &ek, iv_work, AES_ENCRYPT);
		if(memcmp(got, expct, len) != 0)
			{ report_mismatch("AES-CBC enc-single", v->name, got, len, v->ct_hex); failures++; }

		memcpy(iv_work, iv, 16);
		AES_cbc_encrypt(expct, got, len, &dk, iv_work, AES_DECRYPT);
		if(memcmp(got, pt, len) != 0)
			{ report_mismatch("AES-CBC dec-single", v->name, got, len, v->pt_hex); failures++; }

		if(len >= 32)
		{
			memcpy(iv_work, iv, 16);
			memset(got, 0, sizeof(got));
			for(off = 0; off < len; off += 16)
				{ AES_cbc_encrypt(pt + off, got + off, 16, &ek, iv_work, AES_ENCRYPT); }
			if(memcmp(got, expct, len) != 0)
				{ report_mismatch("AES-CBC enc-chunked", v->name, got, len, v->ct_hex); failures++; }

			memcpy(iv_work, iv, 16);
			memset(got, 0, sizeof(got));
			for(off = 0; off < len; off += 16)
				{ AES_cbc_encrypt(expct + off, got + off, 16, &dk, iv_work, AES_DECRYPT); }
			if(memcmp(got, pt, len) != 0)
				{ report_mismatch("AES-CBC dec-chunked", v->name, got, len, v->pt_hex); failures++; }
		}
	}

	/* 3. AesCtxIni / AesEncrypt / AesDecrypt (ECB + CBC) + ncam-aes.c void* wrappers */
	{
		uint8_t key[16], iv[16], pt[32], ct_ecb[32], ct_cbc[32], got[32];
		hex_decode(NIST_AES128_KEY, key, 16);
		hex_decode(NIST_AES_CBC_IV, iv, 16);
		hex_decode(NIST_AES_PT1 NIST_AES_PT2, pt, 32);
		hex_decode(NIST_AES128_ECB_CT1 NIST_AES128_ECB_CT2, ct_ecb, 32);
		hex_decode(NIST_AES128_CBC_CT2, ct_cbc, 32);

#ifdef TEST_HAS_FAST_AES
		AesCtx c;
		AesCtxIni(&c, NULL, key, KEY128, EBC);
		AesEncrypt(&c, pt, got, 16);
		if(memcmp(got, ct_ecb, 16) != 0)
			{ report_mismatch("AesCtx-ECB enc", "F.1.1", got, 16, NIST_AES128_ECB_CT1); failures++; }
		AesCtxIni(&c, NULL, key, KEY128, EBC);
		AesDecrypt(&c, ct_ecb, got, 16);
		if(memcmp(got, pt, 16) != 0)
			{ report_mismatch("AesCtx-ECB dec", "F.1.1", got, 16, NIST_AES_PT1); failures++; }

		AesCtxIni(&c, iv, key, KEY128, CBC);
		AesEncrypt(&c, pt, got, 32);
		if(memcmp(got, ct_cbc, 32) != 0)
			{ report_mismatch("AesCtx-CBC enc", "F.2.1", got, 32, NIST_AES128_CBC_CT2); failures++; }
		AesCtxIni(&c, iv, key, KEY128, CBC);
		AesDecrypt(&c, ct_cbc, got, 32);
		if(memcmp(got, pt, 32) != 0)
			{ report_mismatch("AesCtx-CBC dec", "F.2.1", got, 32, NIST_AES_PT1 NIST_AES_PT2); failures++; }
#endif

		/* 4. ncam-aes.c void* wrappers */
		char key_ascii[17];
		memcpy(key_ascii, key, 16);
		key_ascii[16] = '\0';
		struct aes_keys *ak = NULL;
		if(!aes_set_key_alloc(&ak, key_ascii))
		{
			test_failf("aes_set_key_alloc failed");
			return failures + 1;
		}
		uint8_t iv_work[16];

		memcpy(got, pt, 32);
		memcpy(iv_work, iv, 16);
		aes_cbc_encrypt(ak, got, 32, iv_work);
		if(memcmp(got, ct_cbc, 32) != 0)
			{ report_mismatch("aes_cbc_encrypt", "F.2.1", got, 32, NIST_AES128_CBC_CT2); failures++; }

		memcpy(got, ct_cbc, 32);
		memcpy(iv_work, iv, 16);
		aes_cbc_decrypt(ak, got, 32, iv_work);
		if(memcmp(got, pt, 32) != 0)
			{ report_mismatch("aes_cbc_decrypt", "F.2.1", got, 32, NIST_AES_PT1 NIST_AES_PT2); failures++; }

		memcpy(got, pt, 32);
		aes_encrypt_idx(ak, got, 32);
		if(memcmp(got, ct_ecb, 32) != 0)
			{ report_mismatch("aes_encrypt_idx", "F.1.1", got, 32, NIST_AES128_ECB_CT1 NIST_AES128_ECB_CT2); failures++; }

		memcpy(got, ct_ecb, 32);
		aes_decrypt(ak, got, 32);
		if(memcmp(got, pt, 32) != 0)
			{ report_mismatch("aes_decrypt", "F.1.1", got, 32, NIST_AES_PT1 NIST_AES_PT2); failures++; }

		NULLFREE(ak);
	}

	return failures;
}

#ifdef READER_VIACCESS
static int run_aes_key_list_tests(void)
{
	int failures = 0;
	AES_ENTRY *list = NULL;
	uint8_t key1[16], key2[16], pt[16], ct[16], work[16];
	hex_decode(NIST_AES128_KEY, key1, 16);
	hex_decode(NIST_AES_CBC_IV, key2, 16);

	add_aes_entry(&list, 0x0500, 0x043800, 0, key1);
	add_aes_entry(&list, 0x0600, 0x070800, 1, key2);

	int h1 = aes_present(list, 0x0500, 0x043800, 0);
	int h2 = aes_present(list, 0x0600, 0x070800, 1);
	int hmiss = aes_present(list, 0x1234, 0x000000, 0);
	if(!h1 || !h2 || hmiss)
		{ test_failf("aes_present unexpected h1=%d h2=%d hmiss=%d", h1, h2, hmiss); failures++; }

	hex_decode(NIST_AES_PT1, pt, 16);
	AES_KEY ek;
	AES_set_encrypt_key(key1, 128, &ek);
	AES_encrypt(pt, ct, &ek);

	memcpy(work, ct, 16);
	int rc = aes_decrypt_from_list(list, 0x0500, 0x043800, 0, work, 16);
	if(rc < 0 || memcmp(work, pt, 16) != 0)
		{ report_mismatch("aes_decrypt_from_list", "rt", work, 16, NIST_AES_PT1); failures++; }

	aes_clear_entries(&list);
	return failures;
}
#endif

/* ========================================================================= */
/*  Crypto: DES / 3DES, IDEA, RC6, Bignum                                    */
/* ========================================================================= */

#ifdef TEST_HAS_DES
static int run_des_tests(void)
{
	int failures = 0;

	/* DES ECB single block (FIPS 81 / Stallings) */
	uint8_t s_key[8], s_pt[8], s_ct[8], b8[8];
	hex_decode("133457799bbcdff1", s_key, 8);
	hex_decode("0123456789abcdef", s_pt, 8);
	hex_decode("85e813540f0ab405", s_ct, 8);

	memcpy(b8, s_pt, 8);
	des_ecb_encrypt(b8, s_key, 8);
	if(memcmp(b8, s_ct, 8) != 0)
		{ report_mismatch("DES-ECB enc", "Stallings", b8, 8, "85e813540f0ab405"); failures++; }
	memcpy(b8, s_ct, 8);
	des_ecb_decrypt(b8, s_key, 8);
	if(memcmp(b8, s_pt, 8) != 0)
		{ report_mismatch("DES-ECB dec", "Stallings", b8, 8, "0123456789abcdef"); failures++; }

	/* DES-CBC KAT (verified against OpenSSL des-cbc) */
	{
		uint8_t key[8], iv[8], iv_w[8], pt[16], expct[16], buf[16];
		hex_decode("0123456789abcdef", key, 8);
		hex_decode("1234567890abcdef", iv, 8);
		hex_decode("00000000000000001111111111111111", pt, 16);
		hex_decode("bd661569ae874e2564ac6b48fd53b66d", expct, 16);

		memcpy(buf, pt, 16); memcpy(iv_w, iv, 8);
		des_cbc_encrypt(buf, iv_w, key, 16);
		if(memcmp(buf, expct, 16) != 0)
			{ report_mismatch("DES-CBC enc", "KAT", buf, 16, "bd661569ae874e2564ac6b48fd53b66d"); failures++; }

		memcpy(buf, expct, 16); memcpy(iv_w, iv, 8);
		des_cbc_decrypt(buf, iv_w, key, 16);
		if(memcmp(buf, pt, 16) != 0)
			{ report_mismatch("DES-CBC dec", "KAT", buf, 16, "00000000000000001111111111111111"); failures++; }
	}

	/* 3DES-EDE2-CBC KAT (verified against OpenSSL des-ede-cbc) */
	{
		uint8_t k1[8], k2[8], iv[8], iv_w[8], pt[16], expct[16], buf[16];
		hex_decode("0123456789abcdef", k1, 8);
		hex_decode("fedcba9876543210", k2, 8);
		hex_decode("a1b2c3d4e5f6a7b8", iv, 8);
		hex_decode("00000000000000001111111111111111", pt, 16);
		hex_decode("1da2ecb423be00f72e9fb046777c3ca9", expct, 16);

		memcpy(buf, pt, 16); memcpy(iv_w, iv, 8);
		des_ede2_cbc_encrypt(buf, iv_w, k1, k2, 16);
		if(memcmp(buf, expct, 16) != 0)
			{ report_mismatch("3DES-EDE2-CBC enc", "KAT", buf, 16, "1da2ecb423be00f72e9fb046777c3ca9"); failures++; }

		memcpy(buf, expct, 16); memcpy(iv_w, iv, 8);
		des_ede2_cbc_decrypt(buf, iv_w, k1, k2, 16);
		if(memcmp(buf, pt, 16) != 0)
			{ report_mismatch("3DES-EDE2-CBC dec", "KAT", buf, 16, "00000000000000001111111111111111"); failures++; }
	}

	/* 3DES-ECB3 reversal */
	{
		uint8_t key[16], pt[8], tmp[8];
		hex_decode("0123456789abcdeffedcba9876543210", key, 16);
		hex_decode("1111222233334444", pt, 8);
		memcpy(tmp, pt, 8);
		des_ecb3_encrypt(tmp, key);
		des_ecb3_decrypt(tmp, key);
		if(memcmp(tmp, pt, 8) != 0)
			{ report_mismatch("3DES-ECB3 reversal", "rt", tmp, 8, "1111222233334444"); failures++; }
	}

	/* Raw des() schedule + odd-parity helpers */
	{
		uint32_t ks[32];
		des_set_key(s_key, ks);

		memcpy(b8, s_pt, 8);
		des(b8, ks, 1);
		if(memcmp(b8, s_ct, 8) != 0)
			{ report_mismatch("des() enc", "Stallings", b8, 8, "85e813540f0ab405"); failures++; }
		memcpy(b8, s_ct, 8);
		des(b8, ks, 0);
		if(memcmp(b8, s_pt, 8) != 0)
			{ report_mismatch("des() dec", "Stallings", b8, 8, "0123456789abcdef"); failures++; }

		uint8_t k8[8] = { 0, 1, 2, 3, 4, 5, 6, 7 };
		const uint8_t exp8[8] = { 1, 1, 2, 2, 4, 4, 7, 7 };
		if(check_parity(k8) != 0)
			{ test_failf("check_parity accepted even-parity key"); failures++; }
		des_set_odd_parity(k8);
		if(memcmp(k8, exp8, 8) != 0 || check_parity(k8) != 1)
			{ report_mismatch("des_set_odd_parity", "small", k8, 8, "0101020204040707"); failures++; }
	}
	return failures;
}
#endif /* TEST_HAS_DES */

#ifdef TEST_HAS_IDEA
static int run_idea_tests(void)
{
	int failures = 0;
	uint8_t key[16], pt[8], expct[8], got[8], back[8];
	IDEA_KEY_SCHEDULE ks_e, ks_d;

	/* Lai/Massey Ascom spec KAT */
	hex_decode("00010002000300040005000600070008", key, 16);
	hex_decode("0000000100020003", pt, 8);
	hex_decode("11fbed2b01986de5", expct, 8);
	idea_set_encrypt_key(key, &ks_e);
	idea_set_decrypt_key(&ks_e, &ks_d);

	idea_ecb_encrypt(pt, got, &ks_e);
	if(memcmp(got, expct, 8) != 0)
		{ report_mismatch("IDEA enc", "Ascom", got, 8, "11fbed2b01986de5"); failures++; }
	idea_ecb_encrypt(expct, back, &ks_d);
	if(memcmp(back, pt, 8) != 0)
		{ report_mismatch("IDEA dec", "Ascom", back, 8, "0000000100020003"); failures++; }

	/* CBC reversal */
	uint8_t iv[8], iv_w[8], cbc_pt[16], cbc_buf[16];
	hex_decode("48656c6c6f2c20494445412074657374", cbc_pt, 16);
	hex_decode("a1b2c3d4e5f6a7b8", iv, 8);
	memcpy(cbc_buf, cbc_pt, 16);
	memcpy(iv_w, iv, 8);
	idea_cbc_encrypt(cbc_buf, cbc_buf, 16, &ks_e, iv_w, IDEA_ENCRYPT);
	memcpy(iv_w, iv, 8);
	idea_cbc_encrypt(cbc_buf, cbc_buf, 16, &ks_d, iv_w, IDEA_DECRYPT);
	if(memcmp(cbc_buf, cbc_pt, 16) != 0)
		{ test_failf("IDEA-CBC reversal failed"); failures++; }

	return failures;
}
#endif

#ifdef TEST_HAS_RC6
static int run_rc6_tests(void)
{
	int failures = 0;
	uint8_t key[16], pt[16], expct[16], buf[16];
	RC6KEY S;
	unsigned int in[4], out[4];

	/* RC6-32/20/16 paper Appendix A all-zero KAT */
	hex_decode("00000000000000000000000000000000", key, 16);
	hex_decode("00000000000000000000000000000000", pt, 16);
	hex_decode("8fc3a53656b1f778c129df4e9848a41e", expct, 16);
	rc6_key_setup(key, 16, S);

	memcpy(in, pt, 16);
	rc6_block_encrypt(in, out, 1, S);
	memcpy(buf, out, 16);
	if(memcmp(buf, expct, 16) != 0)
		{ report_mismatch("RC6 enc", "all-zero", buf, 16, "8fc3a53656b1f778c129df4e9848a41e"); failures++; }

	memcpy(in, expct, 16);
	rc6_block_decrypt(in, out, 1, S);
	memcpy(buf, out, 16);
	if(memcmp(buf, pt, 16) != 0)
		{ report_mismatch("RC6 dec", "all-zero", buf, 16, "00000000000000000000000000000000"); failures++; }

	return failures;
}
#endif

#ifdef TEST_HAS_BIGNUM
static int run_bn_tests(void)
{
	int failures = 0;
	BIGNUM *a = BN_new(), *b = BN_new(), *m = BN_new(), *r = BN_new();
	BN_CTX *ctx = BN_CTX_new();

	/* BN_mod_exp: 2^10 mod 1001 = 23; 5^117 mod 19 = 1 (odd moduli for Montgomery) */
	BN_set_word(a, 2); BN_set_word(b, 10); BN_set_word(m, 1001);
	BN_mod_exp(r, a, b, m, ctx);
	if(BN_get_word(r) != 23)
		{ test_failf("BN_mod_exp 2^10 mod 1001 got %lu, expected 23", (unsigned long)BN_get_word(r)); failures++; }

	BN_set_word(a, 5); BN_set_word(b, 117); BN_set_word(m, 19);
	BN_mod_exp(r, a, b, m, ctx);
	if(BN_get_word(r) != 1)
		{ test_failf("BN_mod_exp 5^117 mod 19 got %lu, expected 1", (unsigned long)BN_get_word(r)); failures++; }

	/* BN_num_bytes + BN_bn2bin */
	BN_set_word(a, 0x12345678UL);
	uint8_t out[16] = { 0 };
	int n = BN_num_bytes(a);
	int wrote = BN_bn2bin(a, out);
	if(n != 4 || wrote != 4 || !hex_equal(out, 4, "12345678"))
		{ report_mismatch("BN_bn2bin", "u32", out, 4, "12345678"); failures++; }

	/* BN_mod_inverse: 7^-1 mod 26 = 15 */
	BN_set_word(a, 7); BN_set_word(m, 26);
	if(!BN_mod_inverse(r, a, m, ctx) || BN_get_word(r) != 15)
		{ test_failf("BN_mod_inverse 7^-1 mod 26 got %lu, expected 15", (unsigned long)BN_get_word(r)); failures++; }

	/* BN_mul, BN_add_word, BN_sub_word, BN_copy, BN_cmp */
	BN_set_word(a, 123); BN_set_word(b, 456);
	BN_mul(r, a, b, ctx);
	if(BN_get_word(r) != 56088)
		{ test_failf("BN_mul(123, 456) got %lu", (unsigned long)BN_get_word(r)); failures++; }

	BN_set_word(a, 1000); BN_add_word(a, 23); BN_sub_word(a, 500);
	BN_copy(b, a);
	if(BN_get_word(a) != 523 || BN_cmp(a, b) != 0)
		{ test_failf("BN add/sub/copy/cmp mismatch: a=%lu", (unsigned long)BN_get_word(a)); failures++; }

	BN_free(a); BN_free(b); BN_free(m); BN_free(r); BN_CTX_free(ctx);
	return failures;
}
#endif /* TEST_HAS_BIGNUM */

/* ========================================================================= */
/*  WebIF security, template & HTTP tests                                    */
/* ========================================================================= */
#ifdef WEBIF

static void webif_build_digest_hdr(char *dst, size_t dst_sz,
								   const char *user, const char *pwd,
								   const char *method, const char *hdr_uri,
								   const char *nonce, const char *nc,
								   const char *cnonce, const char *opaque)
{
	uint8_t md5tmp[MD5_DIGEST_LENGTH];
	char a1[(MD5_DIGEST_LENGTH * 2) + 1];
	char a2[(MD5_DIGEST_LENGTH * 2) + 1];
	char resp[(MD5_DIGEST_LENGTH * 2) + 1];
	char buf[512];

	snprintf(buf, sizeof(buf), "%s:%s:%s", user, AUTHREALM, pwd);
	char_to_hex(MD5((uint8_t *)buf, cs_strlen(buf), md5tmp), MD5_DIGEST_LENGTH, (uint8_t *)a1);
	snprintf(buf, sizeof(buf), "%s:%s", method, hdr_uri);
	char_to_hex(MD5((uint8_t *)buf, cs_strlen(buf), md5tmp), MD5_DIGEST_LENGTH, (uint8_t *)a2);
	snprintf(buf, sizeof(buf), "%s:%s:%s:%s:auth:%s", a1, nonce, nc, cnonce, a2);
	char_to_hex(MD5((uint8_t *)buf, cs_strlen(buf), md5tmp), MD5_DIGEST_LENGTH, (uint8_t *)resp);
	snprintf(dst, dst_sz,
			 "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", uri=\"%s\", response=\"%s\", qop=auth, nc=%s, cnonce=\"%s\", opaque=\"%s\"",
			 user, AUTHREALM, nonce, hdr_uri, resp, nc, cnonce, opaque);
}

static int run_webif_auth_tests(void)
{
	int failures = 0;
	char *orig_user = cfg.http_user;
	char *orig_pwd = cfg.http_pwd;

	init_noncelocks();
	cfg.http_user = "testuser";
	cfg.http_pwd = "testpass";

	/* 1. High-bit non-hex opaque must still produce a valid nonce and hex replacement */
	{
		char bad_opaque[(MD5_DIGEST_LENGTH * 2) + 1];
		char nonce_out[(MD5_DIGEST_LENGTH * 2) + 1];
		char expectednonce[(MD5_DIGEST_LENGTH * 2) + 1];
		char out_opaque[(MD5_DIGEST_LENGTH * 2) + 1];
		char authhdr[512];
		IN_ADDR_T addr;

		memset(bad_opaque, 'a', MD5_DIGEST_LENGTH * 2);
		bad_opaque[MD5_DIGEST_LENGTH * 2] = '\0';
		bad_opaque[0] = (char)0x81;
		memset(nonce_out, 0, sizeof(nonce_out));
		memset(&addr, 0, sizeof(addr));

		if(!calculate_nonce(NULL, nonce_out, bad_opaque) || cs_strlen(nonce_out) != MD5_DIGEST_LENGTH * 2)
			{ test_failf("calculate_nonce failed for high-bit opaque"); failures++; }

		webif_build_digest_hdr(authhdr, sizeof(authhdr), cfg.http_user, cfg.http_pwd,
							   "GET", "/status.html", nonce_out, "00000001", "0123456789abcdef", bad_opaque);
		int32_t rc = check_auth(authhdr, (char *)"GET", (char *)"/status.html", addr, expectednonce, out_opaque);

		bool opaque_hex_ok = (cs_strlen(out_opaque) == MD5_DIGEST_LENGTH * 2);
		size_t i;
		for(i = 0; opaque_hex_ok && i < MD5_DIGEST_LENGTH * 2; ++i)
		{
			if(!isxdigit((unsigned char)out_opaque[i])) { opaque_hex_ok = false; }
		}
		if(rc <= 0 || !opaque_hex_ok)
			{ test_failf("check_auth high-bit opaque rc=%d hex_ok=%d", rc, opaque_hex_ok); failures++; }
	}

	/* 2. Digest URI binding, nc replay window, IP binding, and per-bucket cap */
	{
		IN_ADDR_T addr1, addr2;
		memset(&addr1, 0, sizeof(addr1));
		memset(&addr2, 0, sizeof(addr2));
		cs_inet_addr("127.0.0.1", &addr1);
		cs_inet_addr("127.0.0.2", &addr2);

		char valid_opaque[(MD5_DIGEST_LENGTH * 2) + 1];
		char valid_nonce[(MD5_DIGEST_LENGTH * 2) + 1];
		memset(valid_opaque, 0, sizeof(valid_opaque));
		memset(valid_nonce, 0, sizeof(valid_nonce));
		if(!calculate_opaque(addr1, valid_opaque) || !calculate_nonce(NULL, valid_nonce, valid_opaque))
		{
			test_failf("calculate_opaque/calculate_nonce failed");
			failures++;
			goto cleanup;
		}

		struct digest_case
		{
			const char *hdr_uri;
			const char *req_uri;
			const char *nc;
			IN_ADDR_T   addr;
			int32_t     expected_rc;
			const char *label;
		} cases[] = {
			{ "/readers.html",                          "/readers.html?label=foo&action=delete", "00000001", addr1, 0, "query-string mismatch" },
			{ "/favicon.ico",                           "/?action=kill&threadid=0x1",            "00000001", addr1, 0, "root-slash replay" },
			{ "/readers.html?label=foo",                "/readers.html?label=foo",               "00000001", addr1, 1, "exact query match nc=1" },
			{ "/readers.html?label=foo",                "/readers.html?label=foo",               "00000001", addr1, 2, "replay nc=1" },
			{ "/status.html",                           "/status.html",                          "00000003", addr1, 1, "out-of-order nc=3" },
			{ "/status.html",                           "/status.html",                          "00000002", addr1, 1, "out-of-order nc=2" },
			{ "/status.html",                           "/status.html",                          "00000002", addr1, 2, "replay nc=2" },
			{ "http://127.0.0.1:8888/status.html?a=1",  "/status.html?a=1",                      "00000004", addr1, 1, "absolute-URI match" },
			{ "/status.html",                           "/status.html",                          "00000005", addr2, 2, "different client IP" },
		};

		size_t ci;
		for(ci = 0; ci < ARRAY_SIZE(cases); ++ci)
		{
			char authhdr[512];
			char expectednonce[(MD5_DIGEST_LENGTH * 2) + 1];
			char out_opaque[(MD5_DIGEST_LENGTH * 2) + 1];
			webif_build_digest_hdr(authhdr, sizeof(authhdr), cfg.http_user, cfg.http_pwd,
								   "GET", cases[ci].hdr_uri, valid_nonce, cases[ci].nc, "fedcba9876543210", valid_opaque);
			int32_t rc = check_auth(authhdr, (char *)"GET", (char *)cases[ci].req_uri, cases[ci].addr, expectednonce, out_opaque);
			if(rc != cases[ci].expected_rc)
				{ test_failf("digest \"%s\" expected rc=%d, got %d", cases[ci].label, cases[ci].expected_rc, rc); failures++; }
		}

		int k;
		for(k = 0; k < AUTHNONCEMAXPERBUCKET + 40; ++k)
		{
			char cap_opaque[(MD5_DIGEST_LENGTH * 2) + 1];
			char cap_nonce[(MD5_DIGEST_LENGTH * 2) + 1];
			snprintf(cap_opaque, sizeof(cap_opaque), "000000000000000000000000%08x", k);
			if(!calculate_nonce(NULL, cap_nonce, cap_opaque) || cs_strlen(cap_nonce) != MD5_DIGEST_LENGTH * 2)
				{ test_failf("bucket cap nonce generation failed at k=%d", k); failures++; break; }
		}
	}

cleanup:
	cfg.http_user = orig_user;
	cfg.http_pwd = orig_pwd;
	return failures;
}

static bool webif_test_write_file(const char *dir, const char *filename, const char *content, size_t len)
{
	char path[256];
	int n = snprintf(path, sizeof(path), "%s/%s", dir, filename);
	if(n < 0 || (size_t)n >= sizeof(path)) { return false; }
	FILE *fp = fopen(path, "wb");
	if(!fp) { return false; }
	bool ok = (len == 0) || (fwrite(content, 1, len, fp) == len);
	fclose(fp);
	return ok;
}

static void webif_test_remove_file(const char *dir, const char *filename)
{
	char path[256];
	int n = snprintf(path, sizeof(path), "%s/%s", dir, filename);
	if(n > 0 && (size_t)n < sizeof(path)) { unlink(path); }
}

static int run_webif_tpl_tests(void)
{
	int failures = 0;

	/* 1. Disk-template header stripping, placeholder termination, and cycle limits */
	char tmpdir[] = "/tmp/ncam_webif_test_XXXXXX";
	if(!mkdtemp(tmpdir))
	{
		test_failf("mkdtemp failed");
		failures++;
	}
	else
	{
		char *orig_tpl = cfg.http_tpl;
		cfg.http_tpl = tmpdir;

		static const char *const tmp_files[] = {
			"T_HDR_EOF.tpl", "T_HDR_SHORT.tpl", "T_HDR_CHUNK.tpl",
			"T_LONG.tpl", "T_UNCLOSED.tpl", "T_TRAILING.tpl", "_CYCLIC.tpl"
		};

		const char hdr_only[] = "<!--NCam;12345;1.20;WITH_LB-->";
		if(webif_test_write_file(tmpdir, "T_HDR_EOF.tpl", hdr_only, sizeof(hdr_only) - 1))
		{
			char *raw = tpl_getUnparsedTpl("T_HDR_EOF", 1, "");
			if(!raw || raw[0] != '\0')
				{ test_failf("T_HDR_EOF expected empty, got \"%s\"", raw ? raw : "(null)"); failures++; }
			NULLFREE(raw);
		}
		else { test_failf("write T_HDR_EOF.tpl failed"); failures++; }

		const char hdr_short[] = "<!--NCam-->body";
		if(webif_test_write_file(tmpdir, "T_HDR_SHORT.tpl", hdr_short, sizeof(hdr_short) - 1))
		{
			char *raw = tpl_getUnparsedTpl("T_HDR_SHORT", 1, "");
			if(!raw || strcmp(raw, "body") != 0)
				{ test_failf("T_HDR_SHORT expected \"body\", got \"%s\"", raw ? raw : "(null)"); failures++; }
			NULLFREE(raw);
		}
		else { test_failf("write T_HDR_SHORT.tpl failed"); failures++; }

		{
			char chunked[1040];
			const char prefix[] = "<!--NCam;1;1.20-->\n";
			size_t pad = 1024 - (sizeof(prefix) - 1);
			memset(chunked, 'x', pad);
			memcpy(chunked + pad, prefix, sizeof(prefix) - 1);
			memcpy(chunked + 1024, "CHUNK2_OK", 9);
			if(webif_test_write_file(tmpdir, "T_HDR_CHUNK.tpl", chunked, 1024 + 9))
			{
				char *raw = tpl_getUnparsedTpl("T_HDR_CHUNK", 1, "");
				if(!raw || strcmp(raw, "CHUNK2_OK") != 0)
					{ test_failf("T_HDR_CHUNK expected \"CHUNK2_OK\", got \"%s\"", raw ? raw : "(null)"); failures++; }
				NULLFREE(raw);
			}
			else { test_failf("write T_HDR_CHUNK.tpl failed"); failures++; }
		}

		const char long_ph[]  = "A=##OKVAR## B=##LONG_PLACEHOLDER_NAME_OVER_THIRTY_CHARS##";
		const char unclosed[] = "A=##OKVAR## C=##UNCLOSED";
		const char trailing[] = "END=##";
		if(webif_test_write_file(tmpdir, "T_LONG.tpl", long_ph, sizeof(long_ph) - 1)
			&& webif_test_write_file(tmpdir, "T_UNCLOSED.tpl", unclosed, sizeof(unclosed) - 1)
			&& webif_test_write_file(tmpdir, "T_TRAILING.tpl", trailing, sizeof(trailing) - 1))
		{
			struct templatevars *vars = tpl_create();
			if(vars)
			{
				tpl_addVar(vars, TPLADD, "OKVAR", "yes");
				const char *o0 = tpl_getTpl(vars, "T_LONG");
				const char *o1 = tpl_getTpl(vars, "T_UNCLOSED");
				const char *o2 = tpl_getTpl(vars, "T_TRAILING");
				if(strcmp(o0, "A=yes B=##LONG_PLACEHOLDER_NAME_OVER_THIRTY_CHARS##") != 0)
					{ test_failf("T_LONG got \"%s\"", o0); failures++; }
				if(strcmp(o1, "A=yes C=##UNCLOSED") != 0)
					{ test_failf("T_UNCLOSED got \"%s\"", o1); failures++; }
				if(strcmp(o2, "END=##") != 0)
					{ test_failf("T_TRAILING got \"%s\"", o2); failures++; }
				tpl_clear(vars);
			}
			else { test_failf("tpl_create failed"); failures++; }
		}
		else { test_failf("write placeholder templates failed"); failures++; }

		const char cyclic[] = "[##TPL_CYCLIC##]";
		if(webif_test_write_file(tmpdir, "_CYCLIC.tpl", cyclic, sizeof(cyclic) - 1))
		{
			struct templatevars *vars = tpl_create();
			if(vars)
			{
				char *out = tpl_getTpl(vars, "_CYCLIC");
				if(!out || out[0] != '[')
					{ test_failf("_CYCLIC unexpected output"); failures++; }
				tpl_clear(vars);
			}
			else { test_failf("tpl_create failed"); failures++; }
		}
		else { test_failf("write _CYCLIC.tpl failed"); failures++; }

		size_t fi;
		for(fi = 0; fi < ARRAY_SIZE(tmp_files); ++fi) { webif_test_remove_file(tmpdir, tmp_files[fi]); }
		rmdir(tmpdir);
		cfg.http_tpl = orig_tpl;
	}

	/* 2. tpl_addTmp growth beyond initial 64 slots + tpl_printf */
	{
		struct templatevars *vars = tpl_create();
		if(vars)
		{
			int i;
			for(i = 0; i < 100; ++i)
			{
				if(strcmp(urlencode(vars, "a b&c"), "a+b%26c") != 0)
					{ test_failf("urlencode mismatch at iter %d", i); failures++; break; }
			}
			tpl_printf(vars, TPLADD, "PVAL", "n=%d", 42);
			if(strcmp(tpl_getVar(vars, "PVAL"), "n=42") != 0)
				{ test_failf("tpl_printf PVAL mismatch"); failures++; }
			tpl_clear(vars);
		}
		else { test_failf("tpl_create failed"); failures++; }
	}

	/* 3. tpl_getFilePathInSubdir path-traversal rejection */
	{
		static const struct
		{
			const char *subdir;
			const char *name;
			const char *ext;
			const char *expected;
		} path_cases[] = {
			{ "",        "IC_../secret", ".tpl", "" },
			{ "",        "IC_/sub",      ".tpl", "" },
			{ "../etc/", "site",         ".css", "" },
			{ "/etc/",   "site",         ".css", "" },
			{ "dark/",   "site",         ".css", "/etc/tpl/dark/site.css" },
		};
		size_t pi;
		for(pi = 0; pi < ARRAY_SIZE(path_cases); ++pi)
		{
			char outpath[256];
			const char *res = tpl_getFilePathInSubdir("/etc/tpl", path_cases[pi].subdir,
													  path_cases[pi].name, path_cases[pi].ext,
													  outpath, sizeof(outpath));
			if(strcmp(res, path_cases[pi].expected) != 0)
			{
				test_failf("tpl_getFilePathInSubdir(\"%s\", \"%s\") got \"%s\", expected \"%s\"",
						   path_cases[pi].subdir, path_cases[pi].name, res, path_cases[pi].expected);
				failures++;
			}
		}
	}

	return failures;
}

static int run_webif_http_tests(void)
{
	int failures = 0;

	/* 1. parse_modifiedsince (January month index 0) */
	char jan_hdr[] = "If-Modified-Since: Sat, 10 Jan 2026 05:00:00 GMT";
	time_t jan_ts = parse_modifiedsince(jan_hdr);
	if(jan_ts <= 0)
		{ test_failf("parse_modifiedsince failed for January (got %lld)", (long long)jan_ts); failures++; }

	/* 2. parseParams valueless flags */
	char qstr[] = "flag1&key=val+1&flag2&empty=&last=ok";
	struct uriparams p;
	memset(&p, 0, sizeof(p));
	parseParams(&p, qstr);
	if(strcmp(getParam(&p, "key"), "val 1") != 0
		|| strcmp(getParam(&p, "last"), "ok") != 0
		|| strcmp(getParam(&p, "flag1"), "") != 0)
	{
		test_failf("parseParams broken (key=\"%s\" last=\"%s\")", getParam(&p, "key"), getParam(&p, "last"));
		failures++;
	}

	/* 3. urldecode, urlencode(NULL), xml_encode control characters */
	char u1[] = "a%00b%ZZc%2Fd";
	urldecode(u1);
	if(strcmp(u1, "a%00b%ZZc/d") != 0)
		{ test_failf("urldecode got \"%s\"", u1); failures++; }

	struct templatevars *vars = tpl_create();
	if(vars)
	{
		if(strcmp(urlencode(vars, NULL), "") != 0)
			{ test_failf("urlencode(NULL) not empty"); failures++; }
		const char ctrl[] = "A\x01\x07\t\n\r\x1f" "B";
		char *xout = xml_encode(vars, ctrl);
		if(strcmp(xout, "A\t\n&#13;B") != 0)
			{ test_failf("xml_encode control chars got \"%s\"", xout); failures++; }
		tpl_clear(vars);
	}
	else { test_failf("tpl_create failed"); failures++; }

	/* 4. webif_check_csrf_origin() browser-header CSRF validation */
	static const struct
	{
		const char *host;
		const char *origin;
		const char *sec_fetch_site;
		bool        expected;
		const char *label;
	} csrf_cases[] = {
		/* Allowed: non-browser / non-cross-site */
		{ "ncam.local:8888", NULL,                         NULL,          true,  "no headers" },
		{ NULL,               NULL,                         NULL,          true,  "all null" },
		{ "127.0.0.1:8888",   NULL,                         "same-origin", true,  "same-origin no Origin" },
		{ "127.0.0.1:8888",   NULL,                         "same-site",   true,  "same-site no Origin" },
		{ "127.0.0.1:8888",   NULL,                         "none",        true,  "direct nav" },
		/* Allowed: matching Origin + Host (case, default ports, IPv6, null+same-origin) */
		{ "ncam.local:8888", "http://NCAM.LOCAL:8888",    "same-origin", true,  "case-insensitive host" },
		{ "ncam.local:80",   "http://ncam.local",         "same-origin", true,  "http default port host" },
		{ "ncam.local",      "http://ncam.local:80",      "same-origin", true,  "http default port origin" },
		{ "ncam.local:443",  "https://ncam.local",        "same-origin", true,  "https default port" },
		{ "[::1]:8888",       "https://[::1]:8888",         "same-origin", true,  "IPv6 explicit port" },
		{ "[::1]",            "https://[::1]:443",          "same-origin", true,  "IPv6 default port" },
		{ "ncam.local:8888", "null",                       "same-origin", true,  "null Origin same-origin" },
		/* Blocked: cross-site, untrusted null Origin, scheme/port/host/syntax mismatch */
		{ "ncam.local:8888", "http://ncam.local:8888",    "cross-site",  false, "cross-site fetch" },
		{ "ncam.local:8888", NULL,                         "cross-site",  false, "cross-site no Origin" },
		{ "ncam.local:8888", "null",                       NULL,          false, "null Origin no SFS" },
		{ "ncam.local:8888", "null",                       "none",        false, "null Origin SFS none" },
		{ "ncam.local:8888", "null",                       "same-site",   false, "null Origin same-site" },
		{ "ncam.local:8888", "null",                       "cross-site",  false, "null Origin cross-site" },
		{ "ncam.local:8888", "http://evil.example:8888",   "same-origin", false, "evil host" },
		{ "ncam.local:8888", "http://ncam.local:9999",    "same-origin", false, "port mismatch" },
		{ "ncam.local:80",   "https://ncam.local",        "same-origin", false, "https vs port 80" },
		{ NULL,               "http://ncam.local:8888",    "same-origin", false, "missing Host" },
		{ "ncam.local:8888", "javascript://ncam.local:8888", "same-origin", false, "bad scheme" },
		{ "ncam.local:8888", "http://ncam.local:8888/path",  "same-origin", false, "origin with path" },
		{ "ncam.local:8888", "http://user@ncam.local:8888",  "same-origin", false, "origin with userinfo" },
	};

	size_t ci;
	for(ci = 0; ci < ARRAY_SIZE(csrf_cases); ++ci)
	{
		bool got = webif_check_csrf_origin(csrf_cases[ci].host, csrf_cases[ci].origin, csrf_cases[ci].sec_fetch_site);
		if(got != csrf_cases[ci].expected)
		{
			test_failf("webif_check_csrf_origin \"%s\" expected %d, got %d",
					   csrf_cases[ci].label, csrf_cases[ci].expected, got);
			failures++;
		}
	}

	/* 5. send_headers() Connection / Keep-Alive header formatting */
	{
		extern pthread_key_t getkeepalive;
		if(pthread_key_create(&getkeepalive, NULL) != 0)
		{
			test_failf("pthread_key_create(getkeepalive) failed");
			failures++;
		}
		else
		{
			static const struct
			{
				bool        set_ptr;
				int8_t      enabled;
				int32_t     remaining;
				const char *expect_conn;
				const char *expect_ka;
				const char *label;
			} ka_cases[] = {
				{ true,  1, 99, "Connection: Keep-Alive\r\n", "Keep-Alive: timeout=10, max=99\r\n", "keepalive max=99" },
				{ true,  1, 1,  "Connection: Keep-Alive\r\n", "Keep-Alive: timeout=10, max=1\r\n",  "keepalive max=1" },
				{ true,  1, 0,  "Connection: Keep-Alive\r\n", "Keep-Alive: timeout=10\r\n",         "keepalive no max" },
				{ true,  0, 99, "Connection: close\r\n",      NULL,                                 "disabled" },
				{ false, 0, 0,  "Connection: close\r\n",      NULL,                                 "null tls" },
			};

			size_t ki;
			for(ki = 0; ki < ARRAY_SIZE(ka_cases); ++ki)
			{
				struct s_keepalive ka = { ka_cases[ki].enabled, ka_cases[ki].remaining };
				int fds[2];
				if(pipe(fds) != 0)
				{
					test_failf("pipe() failed for \"%s\"", ka_cases[ki].label);
					failures++;
					continue;
				}
				FILE *wfp = fdopen(fds[1], "w");
				if(!wfp)
				{
					close(fds[0]);
					close(fds[1]);
					test_failf("fdopen() failed for \"%s\"", ka_cases[ki].label);
					failures++;
					continue;
				}

				pthread_setspecific(getkeepalive, ka_cases[ki].set_ptr ? &ka : NULL);
				send_headers(wfp, 200, (char *)"OK", NULL, (char *)"text/plain", 0, 0, NULL, 1);
				fclose(wfp);

				char hdrbuf[1024];
				ssize_t nread = read(fds[0], hdrbuf, sizeof(hdrbuf) - 1);
				close(fds[0]);
				if(nread < 0) { nread = 0; }
				hdrbuf[nread] = '\0';

				if(!strstr(hdrbuf, ka_cases[ki].expect_conn))
				{
					test_failf("send_headers \"%s\" missing \"%s\"", ka_cases[ki].label, ka_cases[ki].expect_conn);
					failures++;
				}
				if(ka_cases[ki].expect_ka)
				{
					if(!strstr(hdrbuf, ka_cases[ki].expect_ka))
					{
						test_failf("send_headers \"%s\" missing \"%s\"", ka_cases[ki].label, ka_cases[ki].expect_ka);
						failures++;
					}
				}
				else if(strstr(hdrbuf, "Keep-Alive:"))
				{
					test_failf("send_headers \"%s\" unexpectedly emitted Keep-Alive header", ka_cases[ki].label);
					failures++;
				}
			}

			pthread_setspecific(getkeepalive, NULL);
			pthread_key_delete(getkeepalive);
		}
	}

	return failures;
}
#endif /* WEBIF */

/* ========================================================================= */
/*  Entry point                                                              */
/* ========================================================================= */

int run_all_tests(void)
{
	int failures = 0;

	failures += run_suite("config: parsers & formatters",  run_config_parser_tests);
	failures += run_suite("config: mk_t formatting/leaks", run_mk_t_tests);
	failures += run_suite("core: b2i conversion",          run_b2i_tests);
	failures += run_suite("core: CSPRNG get_random_bytes", run_random_bytes_tests);
#ifdef CW_CYCLE_CHECK
	failures += run_suite("core: CW cycle check",          run_cwcycle_tests);
#endif
	failures += run_suite("core: cache lookup metadata",   run_cache_tests);
	failures += run_suite("core: CS_MUTEX_LOCK rwlock",    run_rwlock_tests);

	failures += run_suite("crypto: MD5 & MD5-crypt",       run_md5_tests);
#ifdef TEST_HAS_SHA1
	failures += run_suite("crypto: SHA1",                  run_sha1_tests);
	failures += run_suite("crypto: SHA1 input safety",     run_sha1_input_tests);
#if !defined(WITH_SSL) && !defined(WITH_LIBCRYPTO)
	failures += run_suite("crypto: SHA1 update lengths",   run_sha1_length_tests);
#endif
#endif
#ifdef TEST_HAS_SHA256
	failures += run_suite("crypto: SHA256",                run_sha256_tests);
#endif
#ifdef TEST_HAS_MDC2
	failures += run_suite("crypto: MDC2",                  run_mdc2_tests);
#endif
	failures += run_suite("crypto: AES (ECB/CBC/Ctx/API)", run_aes_tests);
#ifdef READER_VIACCESS
	failures += run_suite("crypto: AES key list",          run_aes_key_list_tests);
#endif
#ifdef TEST_HAS_DES
	failures += run_suite("crypto: DES / 3DES",            run_des_tests);
#endif
#ifdef TEST_HAS_IDEA
	failures += run_suite("crypto: IDEA",                  run_idea_tests);
#endif
#ifdef TEST_HAS_RC6
	failures += run_suite("crypto: RC6",                   run_rc6_tests);
#endif
#ifdef TEST_HAS_BIGNUM
	failures += run_suite("crypto: Bignum",                run_bn_tests);
#endif

#ifdef WEBIF
	failures += run_suite("webif: Digest auth & replay",   run_webif_auth_tests);
	failures += run_suite("webif: templates & path safety", run_webif_tpl_tests);
	failures += run_suite("webif: HTTP/URL/XML/CSRF",      run_webif_http_tests);
#endif

	printf("Summary: %d failure(s)\n", failures);
	return failures;
}
