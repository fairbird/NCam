#define MODULE_LOG_PREFIX "webif"

#include "globals.h"

#ifdef WEBIF
#include "cscrypt/md5.h"
#include "module-webif-lib.h"
#include "module-webif-tpl.h"
#include "ncam-config.h"
#include "ncam-files.h"
#include "ncam-lock.h"
#include "ncam-string.h"
#include "ncam-time.h"
#include "ncam-net.h"
#if defined(__linux__)
	#include <sys/sysinfo.h>
#elif defined(__APPLE__)
	#include <sys/sysctl.h>
#endif

extern int32_t ssl_active;
extern pthread_key_t getkeepalive;
extern pthread_key_t getssl;
extern CS_MUTEX_LOCK *lock_cs;
extern char noncekey[33];

static struct s_nonce *nonce_first[AUTHNONCEHASHBUCKETS];
static CS_MUTEX_LOCK nonce_lock[AUTHNONCEHASHBUCKETS];

/* Parses a value in an authentication string by removing all quotes/whitespace. Note that the original array is modified. */
static char *parse_auth_value(char *value)
{
	char *pch = value;
	char *pch2;
	value = strstr(value, "=");
	if(value != NULL)
	{
		do
		{
			++value;
		}
		while(value[0] == ' ' || value[0] == '"');
		pch = value;
		for(pch2 = value + cs_strlen(value) - 1; pch2 >= value && (pch2[0] == ' ' || pch2[0] == '"' || pch2[0] == '\r' || pch2[0] == '\n'); --pch2) { pch2[0] = '\0'; }
	}
	return pch;
}

/* Parses the date out of a "If-Modified-Since"-header. Note that the original string is modified. */
time_t parse_modifiedsince(char *value)
{
	int32_t day = -1, month = -1, year = -1, hour = -1, minutes = -1, seconds = -1;
	char months[12][4] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
	char *str, *saveptr1 = NULL;
	time_t modifiedheader = 0;
	value += 18;
	// Parse over weekday at beginning...
	while(value[0] == ' ' && value[0] != '\0') { ++value; }
	while(value[0] != ' ' && value[0] != '\0') { ++value; }
	// According to http://www.w3.org/Protocols/rfc2616/rfc2616-sec3.html#sec3.3.1 three different timeformats are allowed so we need a bit logic to parse all of them...
	if(value[0] != '\0')
	{
		++value;
		for(month = 0; month < 12; ++month)
		{
			if(strstr(value, months[month])) { break; }
		}
		if(month > 11) { month = -1; }
		for(str = strtok_r(value, " ", &saveptr1); str; str = strtok_r(NULL, " ", &saveptr1))
		{
			switch(cs_strlen(str))
			{
			case 1:
			case 2:
				day = atoi(str);
				break;

			case 4:
				if(str[0] != 'G')
					{ year = atoi(str); }
				break;

			case 8:
				if(str[2] == ':' && str[5] == ':')
				{
					hour = atoi(str);
					minutes = atoi(str + 3);
					seconds = atoi(str + 6);
				}
				break;

			case 9:
				if(str[2] == '-' && str[6] == '-')
				{
					day = atoi(str);
					year = atoi(str + 7) + 2000;
				}
				break;
			}
		}
		if(day > 0 && day < 32 && month >= 0 && year > 0 && year < 9999 && hour > -1 && hour < 24 && minutes > -1 && minutes < 60 && seconds > -1 && seconds < 60)
		{
			struct tm timeinfo;
			memset(&timeinfo, 0, sizeof(timeinfo));
			timeinfo.tm_mday = day;
			timeinfo.tm_mon = month;
			timeinfo.tm_year = year - 1900;
			timeinfo.tm_hour = hour;
			timeinfo.tm_min = minutes;
			timeinfo.tm_sec = seconds;
			modifiedheader = cs_timegm(&timeinfo);
		}
	}
	return modifiedheader;
}

static time_t webif_monotonic_sec(void)
{
	struct timespec ts;
	if(clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		{ return ts.tv_sec > 0 ? ts.tv_sec : 1; }
	time_t t = time(NULL);
	return t > 0 ? t : 1;
}

/* Generates byte_len cryptographic random bytes encoded as 2*byte_len hex characters + NUL. */
bool webif_random_hex(char *dst, size_t byte_len)
{
	uint8_t raw[32];
	if(!dst || byte_len == 0 || byte_len > sizeof(raw))
		{ return false; }
	if(!get_secure_random_bytes(raw, (uint32_t)byte_len))
	{
		dst[0] = '\0';
		return false;
	
	}
	char_to_hex(raw, (int32_t)byte_len, (uint8_t *)dst);
	return true;
}

/* Calculates a new opaque value. Please note that opaque needs to be at least (MD5_DIGEST_LENGTH * 2) + 1 large. */
bool calculate_opaque(IN_ADDR_T addr, char *opaque)
{
	char noncetmp[128], randhex[33];
	uint8_t md5tmp[MD5_DIGEST_LENGTH];
	if(!webif_random_hex(randhex, 16))
	{
		opaque[0] = '\0';
		return false;
	}
	snprintf(noncetmp, sizeof(noncetmp), "%" PRId64 ":%s:%s", (int64_t)webif_monotonic_sec(), cs_inet_ntoa(addr), randhex);
	char_to_hex(MD5((uint8_t *)noncetmp, cs_strlen(noncetmp), md5tmp), MD5_DIGEST_LENGTH, (uint8_t *)opaque);
	return true;
}

void init_noncelocks(void)
{
	int32_t i;
	for(i = 0; i < AUTHNONCEHASHBUCKETS; ++i)
	{
		cs_lock_create(__func__, &nonce_lock[i], "nonce_lock", 5000);
		nonce_first[i] = NULL;
	}
}

/* Checks that s is a NUL-terminated hexadecimal string of exact length expected_len. */
static bool is_hex_string(const char *s, size_t expected_len)
{
	if(!s) { return false; }
	size_t i;
	for(i = 0; i < expected_len; ++i)
	{
		if(!isxdigit((unsigned char)s[i])) { return false; }
	}
	return s[expected_len] == '\0';
}

static bool parse_auth_nc(const char *s, uint32_t *out)
{
	if(!s || !out) { return false; }
	size_t len = cs_strlen(s);
	if(len == 0 || len > 8) { return false; }
	uint32_t val = 0;
	size_t i;
	for(i = 0; i < len; ++i)
	{
		unsigned char c = (unsigned char)s[i];
		if(!isxdigit(c)) { return false; }
		uint32_t digit = (c >= '0' && c <= '9') ? (uint32_t)(c - '0')
			: (uint32_t)(tolower(c) - 'a' + 10);
		val = (val << 4) | digit;
	}
	if(val == 0) { return false; }
	*out = val;
	return true;
}

static bool consttime_hex_eq(const char *expected, const char *actual, size_t len)
{
	if(!expected || !actual || cs_strlen(actual) != len) { return false; }
	unsigned char diff = 0;
	size_t i;
	for(i = 0; i < len; ++i)
	{
		diff |= (unsigned char)(tolower((unsigned char)expected[i]) ^ tolower((unsigned char)actual[i]));
	}
	return diff == 0;
}

static bool nonce_accept_nc(struct s_nonce *entry, uint32_t nc)
{
	if(nc == 0) { return false; }
	if(nc > entry->max_nc)
	{
		uint32_t diff = nc - entry->max_nc;
		if(diff >= 64)
			{ entry->nc_bitmap = 1ULL; }
		else
			{ entry->nc_bitmap = (entry->nc_bitmap << diff) | 1ULL; }
		entry->max_nc = nc;
		return true;
	}
	uint32_t diff = entry->max_nc - nc;
	if(diff >= 64 || (entry->nc_bitmap & (1ULL << diff)) != 0)
		{ return false; }
	entry->nc_bitmap |= (1ULL << diff);
	return true;
}

static bool digest_uri_matches(const char *digest_uri, const char *req_uri)
{
	if(!digest_uri || !req_uri || !req_uri[0]) { return false; }
	if(strcmp(digest_uri, req_uri) == 0) { return true; }

	/* Normalize RFC 7235 absolute-URI form: http(s)://authority/path[?query] */
	const char *effective_uri = digest_uri;
	const char *p = NULL;
	if(strncasecmp(digest_uri, "http://", 7) == 0) { p = digest_uri + 7; }
	else if(strncasecmp(digest_uri, "https://", 8) == 0) { p = digest_uri + 8; }
	if(p)
	{
		const char *cur = p;
		while(*cur && *cur != '/' && *cur != '?' && *cur != '#') { ++cur; }
		if(cur == p || *cur == '?' || *cur == '#') { return false; }
		effective_uri = (*cur == '/') ? cur : "/";
		if(strcmp(effective_uri, req_uri) == 0) { return true; }
	}

	/*
	 * Allow reverse-proxy subpath prefix stripping (e.g. Apache ProxyPass /ncam/ http://localhost:8888/):
	 * the client signs the external URI ("/ncam/status.html?a=1") while NCam receives "/status.html?a=1".
	 * Require an exact suffix match (including full query string) on a '/' segment boundary and a valid
	 * path-only prefix (no '?', '#', '\\', whitespace, or control chars).
	 */
	if(effective_uri[0] == '/' && req_uri[0] == '/')
	{
		size_t dlen = cs_strlen(effective_uri);
		size_t rlen = cs_strlen(req_uri);
		if(dlen > rlen)
		{
			size_t prefix_len = dlen - rlen;
			if(prefix_len >= 2 && effective_uri[prefix_len - 1] != '/'
				&& strcmp(effective_uri + prefix_len, req_uri) == 0)
			{
				size_t i;
				for(i = 0; i < prefix_len; ++i)
				{
					unsigned char c = (unsigned char)effective_uri[i];
					if(c <= 0x20 || c >= 0x7f || c == '?' || c == '#' || c == '\\')
						{ return false; }
				}
				return true;
			}
		}
	}
	return false;
}

/* Returns 1 if nonce matched, 0 if a fresh/existing-opaque nonce was placed in result, or -1 on CSPRNG failure. */
static int32_t calculate_nonce_ex(const char *nonce, char *result, char *opaque, const IN_ADDR_T *addr, uint32_t nc, bool validate_nc)
{
	struct s_nonce *noncelist, *prev, *foundnonce = NULL, *foundopaque = NULL, *foundexpired = NULL;
	int32_t bucket = (unsigned char)opaque[0] % AUTHNONCEHASHBUCKETS;
	time_t now = webif_monotonic_sec();
	int32_t rc = 0;
	uint32_t count = 0;
	IN_ADDR_T peer_addr;
	memset(&peer_addr, 0, sizeof(peer_addr));
	if(addr) { peer_addr = *addr; }
	cs_writelock(__func__, &nonce_lock[bucket]);
	for(noncelist = nonce_first[bucket], prev = NULL; noncelist; prev = noncelist, noncelist = noncelist->next, ++count)
	{
		if(now > noncelist->expirationdate || count >= AUTHNONCEMAXPERBUCKET)
		{
			if(prev) { prev->next = NULL; }
			else { nonce_first[bucket] = NULL; }
			foundexpired = noncelist;
			break;
		}
		if(nonce && !memcmp(noncelist->nonce, nonce, (MD5_DIGEST_LENGTH * 2) + 1))
		{
			if(noncelist->firstuse && now - noncelist->firstuse > AUTHNONCEVALIDSECS)
			{
				if(prev) { prev->next = noncelist->next; }
				else { nonce_first[bucket] = noncelist->next; }
				noncelist->next = foundexpired;
				foundexpired = noncelist;
				break;
			}
			if(validate_nc)
			{
				if(noncelist->firstuse && addr && !IP_EQUAL(noncelist->addr, peer_addr))
				{
					/* Nonce already bound to a different client IP; issue a fresh nonce */
					break;
				}
				if(!nonce_accept_nc(noncelist, nc))
				{
					/* Replayed or invalid nc; issue a fresh nonce */
					break;
				}
			}
			if(!noncelist->firstuse)
			{
				noncelist->firstuse = now;
				if(addr) { IP_ASSIGN(noncelist->addr, peer_addr); }
			}
			memcpy(result, noncelist->nonce, (MD5_DIGEST_LENGTH * 2) + 1);
			foundnonce = noncelist;
			rc = 1;
			break;
		}
		else if(!noncelist->firstuse && !memcmp(noncelist->opaque, opaque, (MD5_DIGEST_LENGTH * 2) + 1))
		{
			foundopaque = noncelist;
		}
	}
	if(!foundnonce && foundopaque)
		{ memcpy(result, foundopaque->nonce, (MD5_DIGEST_LENGTH * 2) + 1); }
	if(!foundnonce && !foundopaque)
	{
		char noncetmp[128], randhex[33];
		uint8_t md5tmp[MD5_DIGEST_LENGTH];
		if(!webif_random_hex(randhex, 16))
		{
			result[0] = '\0';
			rc = -1;
		}
		else
		{
			snprintf(noncetmp, sizeof(noncetmp), "%" PRId64 ":%s:%s", (int64_t)now, randhex, noncekey);
			char_to_hex(MD5((uint8_t *)noncetmp, cs_strlen(noncetmp), md5tmp), MD5_DIGEST_LENGTH, (uint8_t *)result);
			if(cs_malloc(&noncelist, sizeof(struct s_nonce)))
			{
				noncelist->expirationdate = now + AUTHNONCEEXPIRATION;
				memcpy(noncelist->nonce, result, (MD5_DIGEST_LENGTH * 2) + 1);
				memcpy(noncelist->opaque, opaque, (MD5_DIGEST_LENGTH * 2) + 1);
				noncelist->next = nonce_first[bucket];
				nonce_first[bucket] = noncelist;
			}
			/* Enforce bucket cap after prepending if the loop terminated early */
			uint32_t seen = 0;
			for(noncelist = nonce_first[bucket], prev = NULL; noncelist; prev = noncelist, noncelist = noncelist->next, ++seen)
			{
				if(seen >= AUTHNONCEMAXPERBUCKET)
				{
					if(prev) { prev->next = NULL; }
					struct s_nonce *tail = noncelist;
					while(tail->next) { tail = tail->next; }
					tail->next = foundexpired;
					foundexpired = noncelist;
					break;
				}
			}
		}
	}
	cs_writeunlock(__func__, &nonce_lock[bucket]);
	while(foundexpired)
	{
		prev = foundexpired;
		foundexpired = foundexpired->next;
		NULLFREE(prev);
	}
	return rc;
}

/* Calculates the currently valid nonce value and copies it to result. Please note that nonce (may be NULL), opaque and result needs to be at least (MD5_DIGEST_LENGTH * 2) + 1 large. */
bool calculate_nonce(char *nonce, char *result, char *opaque)
{
	return calculate_nonce_ex(nonce, result, opaque, NULL, 0, false) >= 0;
}

static void md5_update_str(MD5_CTX *ctx, const char *s)
{
	if(s && *s)
		{ MD5_Update(ctx, (const unsigned char *)s, (unsigned int)cs_strlen(s)); }
}

/* Checks if authentication is correct. Returns 0 if not correct, 1 if correct, 2 if nonce isn't valid anymore, and -1 on internal error (e.g. CSPRNG failure).
   Note that authstring will be modified. */
int32_t check_auth(char *authstring, char *method, char *path, IN_ADDR_T addr, char *expectednonce, char *opaque)
{
	int32_t authok = 0, uriok = 0;
	char authnonce[(MD5_DIGEST_LENGTH * 2) + 1];
	memset(authnonce, 0, sizeof(authnonce));
	char *authnc = "";
	char *authcnonce = "";
	char *authresponse = "";
	char *uri = "";
	char *username = "";
	char *expectedPassword = cfg.http_pwd;
	char *pch = authstring;
	char *pch2;
	char *saveptr1 = NULL;
	memset(opaque, 0, (MD5_DIGEST_LENGTH * 2) + 1);

	if(strncasecmp(pch, "Authorization:", 14) == 0) { pch += 14; }
	while(pch[0] == ' ' || pch[0] == '\t') { ++pch; }
	if(strncasecmp(pch, "Digest", 6) != 0 || (pch[6] != ' ' && pch[6] != '\t'))
	{
		cs_log("unauthorized access from %s - invalid credentials", cs_inet_ntoa(addr));
		return 0;
	}
	pch += 7;

	for(pch = strtok_r(pch, ",", &saveptr1); pch; pch = strtok_r(NULL, ",", &saveptr1))
	{
		pch2 = pch;
		while(pch2[0] == ' ' && pch2[0] != '\0') { ++pch2; }
		if(strncmp(pch2, "nonce", 5) == 0)
		{
			cs_strncpy(authnonce, parse_auth_value(pch2), sizeof(authnonce));
		}
		else if(strncmp(pch2, "nc", 2) == 0)
		{
			authnc = parse_auth_value(pch2);
		}
		else if(strncmp(pch2, "cnonce", 6) == 0)
		{
			authcnonce = parse_auth_value(pch2);
		}
		else if(strncmp(pch2, "response", 8) == 0)
		{
			authresponse = parse_auth_value(pch2);
		}
		else if(strncmp(pch2, "uri", 3) == 0)
		{
			uri = parse_auth_value(pch2);
		}
		else if(strncmp(pch2, "username", 8) == 0)
		{
			username = parse_auth_value(pch2);
		}
		else if(strncmp(pch2, "opaque", 6) == 0)
		{
			char *tmp = parse_auth_value(pch2);
			cs_strncpy(opaque, tmp, (MD5_DIGEST_LENGTH * 2) + 1);
		}
	}

	if(digest_uri_matches(uri, path)) { uriok = 1; }
	if(uriok == 1 && streq(username, cfg.http_user))
	{
		char A1[(MD5_DIGEST_LENGTH * 2) + 1], A2[(MD5_DIGEST_LENGTH * 2) + 1], A3[(MD5_DIGEST_LENGTH * 2) + 1];
		uint8_t md5tmp[MD5_DIGEST_LENGTH];
		MD5_CTX ctx;

		MD5_Init(&ctx);
		md5_update_str(&ctx, username);
		md5_update_str(&ctx, ":");
		md5_update_str(&ctx, AUTHREALM);
		md5_update_str(&ctx, ":");
		md5_update_str(&ctx, expectedPassword);
		MD5_Final(md5tmp, &ctx);
		char_to_hex(md5tmp, MD5_DIGEST_LENGTH, (uint8_t *)A1);

		MD5_Init(&ctx);
		md5_update_str(&ctx, method);
		md5_update_str(&ctx, ":");
		md5_update_str(&ctx, uri);
		MD5_Final(md5tmp, &ctx);
		char_to_hex(md5tmp, MD5_DIGEST_LENGTH, (uint8_t *)A2);

		MD5_Init(&ctx);
		md5_update_str(&ctx, A1);
		md5_update_str(&ctx, ":");
		md5_update_str(&ctx, authnonce);
		md5_update_str(&ctx, ":");
		md5_update_str(&ctx, authnc);
		md5_update_str(&ctx, ":");
		md5_update_str(&ctx, authcnonce);
		md5_update_str(&ctx, ":auth:");
		md5_update_str(&ctx, A2);
		MD5_Final(md5tmp, &ctx);
		char_to_hex(md5tmp, MD5_DIGEST_LENGTH, (uint8_t *)A3);

		if(consttime_hex_eq(A3, authresponse, MD5_DIGEST_LENGTH * 2))
		{
			uint32_t nc_val = 0;
			bool nc_ok = parse_auth_nc(authnc, &nc_val);
			if(!is_hex_string(opaque, MD5_DIGEST_LENGTH * 2) && !calculate_opaque(addr, opaque))
			{
				cs_log("WebIf: CSPRNG failure generating opaque for %s", cs_inet_ntoa(addr));
				return -1;
			}
			int32_t nrc = nc_ok ? calculate_nonce_ex(authnonce, expectednonce, opaque, &addr, nc_val, true) : 0;
			if(nrc == 1)
			{
				authok = 1;
			}
			else if(nrc < 0)
			{
				cs_log("WebIf: CSPRNG failure generating nonce for %s", cs_inet_ntoa(addr));
				return -1;
			}
			else
			{
				if(!nc_ok && !calculate_nonce(NULL, expectednonce, opaque))
				{
					cs_log("WebIf: CSPRNG failure generating nonce for %s", cs_inet_ntoa(addr));
					return -1;
				}
				authok = 2;
				cs_log_dbg(D_TRACE, "WebIf: Received stale header from %s (nonce=%s, expectednonce=%s, opaque=%s).", cs_inet_ntoa(addr), authnonce, expectednonce, opaque);
			}
		}
	}
		if(!authok)
		{	cs_log("unauthorized access from %s - invalid credentials", cs_inet_ntoa(addr)); }
	return authok;
}

int32_t webif_write_raw(char *buf, FILE *f, int32_t len)
{
	errno = 0;
#ifdef WITH_SSL
	if(ssl_active)
	{
		return SSL_write((SSL *)f, buf, len);
	}
	else
#endif
		return fwrite(buf, 1, len, f);
}

bool webif_write_all(const char *buf, FILE *f, size_t len)
{
	size_t written = 0;
	while(written < len)
	{
		size_t chunk = len - written;
		if(chunk > INT32_MAX)
			{ chunk = INT32_MAX; }
		errno = 0;
#ifdef WITH_SSL
		if(ssl_active)
		{
			int ret = SSL_write((SSL *)f, buf + written, (int)chunk);
			if(ret > 0)
			{
				written += (size_t)ret;
				continue;
			}
			int ssl_err = SSL_get_error((SSL *)f, ret);
			if(ssl_err == SSL_ERROR_SYSCALL && errno == EINTR)
				{ continue; }
			return false;
		}
		else
#endif
		{
			size_t ret = fwrite(buf + written, 1, chunk, f);
			if(ret > 0)
			{
				written += ret;
				continue;
			}
			if(errno == EINTR)
			{
				clearerr(f);
				continue;
			}
			return false;
		}
	}
	return true;
}

int32_t webif_write(char *buf, FILE *f)
{
	size_t len = cs_strlen(buf);
	if(!webif_write_all(buf, f, len))
		{ return -1; }
	return (len > (size_t)INT32_MAX) ? INT32_MAX : (int32_t)len;
}

int32_t webif_read(char *buf, int32_t num, FILE *f)
{
	errno = 0;
#ifdef WITH_SSL
	if(ssl_active)
	{
		return SSL_read((SSL *)f, buf, num);
	}
	else
#endif
		return read(fileno(f), buf, num);
}

static void webif_buf_appendf(char **pos, size_t *rem, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void webif_buf_appendf(char **pos, size_t *rem, const char *fmt, ...)
{
	if(*rem <= 1) { return; }
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(*pos, *rem, fmt, ap);
	va_end(ap);
	if(n > 0)
	{
		if((size_t)n >= *rem)
		{
			*pos += *rem - 1;
			*rem = 1;
		}
		else
		{
			*pos += n;
			*rem -= (size_t)n;
		}
	}
}


void send_headers(FILE *f, int32_t status, char *title, char *extra, char *mime, int32_t cache, int64_t length, char *content, int8_t forcePlain)
{
	time_t now;
	char timebuf[32];
	char buf[sizeof(PROTOCOL) + sizeof(SERVER) + cs_strlen(title) + (extra == NULL ? 0 : cs_strlen(extra) + 2) + (mime == NULL ? 0 : cs_strlen(mime) + 2) + 512];
	char *pos = buf;
	size_t rem = sizeof(buf);
	struct tm timeinfo;

	buf[0] = '\0';
	webif_buf_appendf(&pos, &rem, "%s %d %s\r\n", PROTOCOL, status, title);
	webif_buf_appendf(&pos, &rem, "Server: %s\r\n", SERVER);

	now = time(NULL);
	cs_gmtime_r(&now, &timeinfo);
	strftime(timebuf, sizeof(timebuf), RFC1123FMT, &timeinfo);
	webif_buf_appendf(&pos, &rem, "Date: %s\r\n", timebuf);
	webif_buf_appendf(&pos, &rem, "X-Content-Type-Options: nosniff\r\n");
	webif_buf_appendf(&pos, &rem, "X-Frame-Options: SAMEORIGIN\r\n");
	webif_buf_appendf(&pos, &rem, "Referrer-Policy: same-origin\r\n");

	if(extra)
		{ webif_buf_appendf(&pos, &rem, "%s\r\n", extra); }

	if(mime)
		{ webif_buf_appendf(&pos, &rem, "Content-Type: %s\r\n", mime); }

	if(status != 304)
	{
		if(!cache)
		{
			webif_buf_appendf(&pos, &rem, "Cache-Control: no-store, no-cache, must-revalidate\r\n");
			webif_buf_appendf(&pos, &rem, "Expires: Sat, 10 Jan 2000 05:00:00 GMT\r\n");
		}
		else
		{
			webif_buf_appendf(&pos, &rem, "Cache-Control: public, max-age=7200\r\n");
		}
		webif_buf_appendf(&pos, &rem, "Content-Length: %" PRId64 "\r\n", length);
		webif_buf_appendf(&pos, &rem, "Last-Modified: %s\r\n", timebuf);
		if(content)
		{
			uint32_t checksum = (uint32_t)crc32(0L, (uint8_t *)content, (uint32_t)length);
			webif_buf_appendf(&pos, &rem, "ETag: \"%u\"\r\n", checksum == 0 ? 1 : checksum);
		}
	}
	struct s_keepalive *ka = (struct s_keepalive *)pthread_getspecific(getkeepalive);
	if(ka && ka->enabled)
	{
		webif_buf_appendf(&pos, &rem, "Connection: Keep-Alive\r\n");
		if(ka->remaining > 0)
			{ webif_buf_appendf(&pos, &rem, "Keep-Alive: timeout=%d, max=%d\r\n", WEBIF_KEEPALIVE_TIMEOUT, ka->remaining); }
		else
			{ webif_buf_appendf(&pos, &rem, "Keep-Alive: timeout=%d\r\n", WEBIF_KEEPALIVE_TIMEOUT); }
	}
	else
		{ webif_buf_appendf(&pos, &rem, "Connection: close\r\n"); }
	webif_buf_appendf(&pos, &rem, "\r\n");
	if(forcePlain == 1) { fwrite(buf, 1, cs_strlen(buf), f); }
	else { webif_write(buf, f); }
}

void send_error(FILE *f, int32_t status, char *title, char *extra, char *text, int8_t forcePlain)
{
	char buf[(2 * cs_strlen(title)) + cs_strlen(text) + 128];
	char *pos = buf;
	pos += snprintf(pos, sizeof(buf) - (pos - buf), "<HTML><HEAD><TITLE>%d %s</TITLE></HEAD>\r\n", status, title);
	pos += snprintf(pos, sizeof(buf) - (pos - buf), "<BODY><H4>%d %s</H4>\r\n", status, title);
	pos += snprintf(pos, sizeof(buf) - (pos - buf), "%s\r\n", text);
	snprintf(pos, sizeof(buf) - (pos - buf), "</BODY></HTML>\r\n");
	send_headers(f, status, title, extra, "text/html", 0, cs_strlen(buf), NULL, forcePlain);
	if(forcePlain == 1) { fwrite(buf, 1, cs_strlen(buf), f); }
	else { webif_write(buf, f); }
}

void send_error500(FILE *f)
{
	send_error(f, 500, "Internal Server Error", NULL, "The server encountered an internal error that prevented it from fulfilling this request.", 0);
}

void send_header304(FILE *f, char *extraheader)
{
	send_headers(f, 304, "Not Modified", extraheader, NULL, 1, 0, NULL, 0);
}

/*
 * function for sending files.
 */
#if defined(__GNUC__) && (__GNUC__ >= 12)
#pragma GCC diagnostic ignored "-Wrestrict" /* Fixme: allocated... */
#endif
void send_file(FILE *f, char *filename, char *subdir, time_t modifiedheader, uint32_t etagheader, char *extraheader)
{
	int8_t filen = 0;
	int32_t size = 0;
	char *mimetype = "", *result = " ", *allocated = NULL;
	time_t moddate;
	char path[255];
	char *CSS = NULL;
	char *JSCRIPT = NULL;
	char *JQUERY = NULL;
	char *TOUCH_CSS = NULL;
	char *TOUCH_JSCRIPT = NULL;

	if(!strcmp(filename, "CSS"))
	{
		filename = cfg.http_css ? cfg.http_css : "";
		if(cfg.http_tpl && cfg.http_tpl[0] && subdir && cs_strlen(subdir) > 0)
		{
			filename = tpl_getFilePathInSubdir(cfg.http_tpl, subdir, "site", ".css", path, sizeof(path));
		}
		mimetype = "text/css";
		filen = 1;
	}
	else if(!strcmp(filename, "JS"))
	{
		filename = cfg.http_jscript ? cfg.http_jscript : "";
		if(cfg.http_tpl && cfg.http_tpl[0] && subdir && cs_strlen(subdir) > 0)
		{
			filename = tpl_getFilePathInSubdir(cfg.http_tpl, subdir, "ncam", ".js", path, sizeof(path));
		}
		mimetype = "text/javascript";
		filen = 2;
	}
	else if(!strcmp(filename, "JQ"))
	{
		filename = "";
		if(cfg.http_tpl && cfg.http_tpl[0] && subdir && cs_strlen(subdir) > 0)
		{
			filename = tpl_getFilePathInSubdir(cfg.http_tpl, subdir, "jquery", ".js", path, sizeof(path));
		}
		mimetype = "text/javascript";
		filen = 3;
	}

	struct stat st;
	if(cs_strlen(filename) > 0 && stat(filename, &st) == 0 && S_ISREG(st.st_mode))
	{
		moddate = st.st_mtime;
		// We need at least size 1 or keepalive gets problems on some browsers...
		if(st.st_size > 0)
		{
			FILE *fp;
			int32_t readen;
			if((fp = fopen(filename, "r")) == NULL)
			{
				send_error500(f);
				NULLFREE(CSS);
				return;
			}
			if(!cs_malloc(&allocated, st.st_size + 1))
			{
				send_error500(f);
				fclose(fp);
				NULLFREE(CSS);
				return;
			}
			if((readen = fread(allocated, 1, st.st_size, fp)) == st.st_size)
			{
				allocated[readen] = '\0';
			}
			fclose(fp);
		}

		if(filen == 1 && cfg.http_prepend_embedded_css)    // Prepend Embedded CSS
		{
			char separator [255];
			snprintf(separator, sizeof(separator), "\n/* Begin embedded CSS File: %s */\n", cfg.http_css ? cfg.http_css : filename);
			char *oldallocated = allocated;
			CSS = tpl_getUnparsedTpl("CSS", 1, "");
			int32_t newsize = cs_strlen(CSS) + cs_strlen(separator) + 2;
			if(oldallocated) { newsize += cs_strlen(oldallocated) + 1; }
			if(!cs_malloc(&allocated, newsize))
			{
				if(oldallocated) { NULLFREE(oldallocated); }
				NULLFREE(CSS);
				send_error500(f);
				return;
			}
			if (CSS && allocated != NULL){
				snprintf(allocated, newsize, "%s\n%s\n%s", CSS, separator, (oldallocated != NULL ? oldallocated : ""));
			}
			if(oldallocated) { NULLFREE(oldallocated); }
		}

		if(allocated) { result = allocated; }

	}
	else
	{
		CSS = tpl_getUnparsedTpl("CSS", 1, "");
		JSCRIPT = tpl_getUnparsedTpl("JSCRIPT", 1, "");
		JQUERY = tpl_getUnparsedTpl("JQUERY", 1, "");
#ifdef TOUCH
		TOUCH_CSS = tpl_getUnparsedTpl("TOUCH_CSS", 1, "");
		TOUCH_JSCRIPT = tpl_getUnparsedTpl("TOUCH_JSCRIPT", 1, "");

		if(!subdir || strcmp(subdir, TOUCH_SUBDIR)) {
			if( filen == 1 && cs_strlen(CSS)){ result = CSS; }
			else if ( filen == 2 && cs_strlen(JSCRIPT)){ result = JSCRIPT; }
			else if ( filen == 3 && cs_strlen(JQUERY)){ result = JQUERY; }
		} else {
			if( filen == 1 && cs_strlen(TOUCH_CSS)){ result = TOUCH_CSS; }
			else if ( filen == 2 && cs_strlen(TOUCH_JSCRIPT)){ result = TOUCH_JSCRIPT; }
			else if ( filen == 3 && cs_strlen(JQUERY)){ result = JQUERY; }
		}
#else
		if(filen == 1 && cs_strlen(CSS) > 0){ result = CSS;}
		else if(filen == 2 && cs_strlen(JSCRIPT) > 0){result = JSCRIPT;}
		else if(filen == 3 && cs_strlen(JQUERY) > 0){result = JQUERY;}
#endif
		moddate = first_client->login;
	}

	size = cs_strlen(result);

	if((etagheader == 0 && modifiedheader > 0 && moddate <= modifiedheader) || (etagheader > 0 && (uint32_t)crc32(0L, (uint8_t *)result, size) == etagheader))
	{
		send_header304(f, extraheader);
	}
	else
	{
		send_headers(f, 200, "OK", extraheader, mimetype, 1, size, result, 0);
		webif_write(result, f);
	}
	if(allocated) { NULLFREE(allocated); }
	NULLFREE(CSS);
	NULLFREE(JSCRIPT);
	NULLFREE(JQUERY);
	NULLFREE(TOUCH_CSS);
	NULLFREE(TOUCH_JSCRIPT);
}

/* Parse url parameters and save them to params array. The pch pointer is increased to the position where parsing stopped. */
void parseParams(struct uriparams *params, char *pch)
{
	char *pch2;
	// parsemode = 1 means parsing next param, parsemode = -1 parsing next
	//value; pch2 points to the beginning of the currently parsed string, pch is the current position
	int32_t parsemode = 1;

	if(!params || !pch) { return; }
	pch2 = pch;
	while(pch[0] != '\0')
	{
		if(parsemode == 1 && pch[0] == '&')
		{
			/* Valueless flag parameter (e.g. ?foo&bar=1): store with empty value */
			pch[0] = '\0';
			if(pch2[0] != '\0')
			{
				urldecode(pch2);
				if(params->paramcount >= MAXGETPARAMS) { break; }
				params->params[params->paramcount] = pch2;
				params->values[params->paramcount] = pch;
				++params->paramcount;
			}
			pch2 = pch + 1;
		}
		else if((parsemode == 1 && pch[0] == '=') || (parsemode == -1 && pch[0] == '&'))
		{
			pch[0] = '\0';
			urldecode(pch2);
			if(parsemode == 1)
			{
				if(params->paramcount >= MAXGETPARAMS) { break; }
				++params->paramcount;
				params->params[params->paramcount - 1] = pch2;
			}
			else
			{
				params->values[params->paramcount - 1] = pch2;
			}
			parsemode = -parsemode;
			pch2 = pch + 1;
		}
		++pch;
	}
	/* last value wasn't processed in the loop yet... */
	if(parsemode == -1 && params->paramcount > 0 && params->paramcount <= MAXGETPARAMS)
	{
		urldecode(pch2);
		params->values[params->paramcount - 1] = pch2;
	}
}

static void webif_trim_ows(const char *s, const char **out_start, size_t *out_len)
{
	const char *p = s;
	size_t len;
	if(!p)
	{
		*out_start = NULL;
		*out_len = 0;
		return;
	}
	while(*p == ' ' || *p == '\t') { p++; }
	len = strlen(p);
	while(len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) { len--; }
	*out_start = p;
	*out_len = len;
}

static bool webif_authority_valid(const char *s, size_t len)
{
	size_t i;
	if(!s || len == 0) { return false; }
	for(i = 0; i < len; i++)
	{
		unsigned char c = (unsigned char)s[i];
		if(c <= 0x20 || c >= 0x7f || c == '/' || c == '?' || c == '#' || c == '@')
			{ return false; }
	}
	return true;
}

static size_t webif_strip_default_port(const char *s, size_t len, const char *port_suffix, size_t suffix_len)
{
	size_t prefix_len;
	if(len <= suffix_len || memcmp(s + len - suffix_len, port_suffix, suffix_len) != 0)
		{ return len; }
	prefix_len = len - suffix_len;
	/* Only strip if bracketed IPv6 ([::1]:80) or no earlier ':' exists in host */
	if(s[prefix_len - 1] == ']' || memchr(s, ':', prefix_len) == NULL)
		{ return prefix_len; }
	return len;
}

/*
 * Browser-header CSRF guard (Option A):
 * - Reject Sec-Fetch-Site: cross-site.
 * - When Origin is present, reject "null" (unless Sec-Fetch-Site is explicitly
 *   "same-origin", as Firefox/Safari emit Origin: null under reverse proxies
 *   setting Referrer-Policy: no-referrer), invalid schemes, or any authority
 *   that does not match Host (case-insensitively, normalizing default ports).
 * - Allow requests without browser Origin/Sec-Fetch-Site headers so non-browser
 *   clients (curl, dashboards, Enigma2 plugins) remain compatible.
 */
bool webif_check_csrf_origin(const char *host, const char *origin, const char *fetch_site)
{
	const char *fs_start, *or_start, *h_start;
	size_t fs_len, or_len, h_len;

	webif_trim_ows(fetch_site, &fs_start, &fs_len);
	if(fs_len == 10 && strncasecmp(fs_start, "cross-site", 10) == 0)
		{ return false; }

	webif_trim_ows(origin, &or_start, &or_len);
	if(or_len > 0)
	{
		const char *auth;
		size_t auth_len;
		const char *def_port;
		size_t def_port_len;

		if(or_len == 4 && strncasecmp(or_start, "null", 4) == 0)
			{ return (fs_len == 11 && strncasecmp(fs_start, "same-origin", 11) == 0); }

		if(or_len > 7 && strncasecmp(or_start, "http://", 7) == 0)
		{
			auth = or_start + 7;
			auth_len = or_len - 7;
			def_port = ":80";
			def_port_len = 3;
		}
		else if(or_len > 8 && strncasecmp(or_start, "https://", 8) == 0)
		{
			auth = or_start + 8;
			auth_len = or_len - 8;
			def_port = ":443";
			def_port_len = 4;
		}
		else
		{
			return false;
		}

		webif_trim_ows(host, &h_start, &h_len);
		if(!webif_authority_valid(auth, auth_len) || !webif_authority_valid(h_start, h_len))
			{ return false; }

		auth_len = webif_strip_default_port(auth, auth_len, def_port, def_port_len);
		h_len = webif_strip_default_port(h_start, h_len, def_port, def_port_len);

		if(auth_len != h_len || strncasecmp(auth, h_start, auth_len) != 0)
			{ return false; }
	}

	return true;
}

/* Returns the value of the parameter called name or an empty string if it doesn't exist. */
char *getParam(struct uriparams *params, char *name)
{
	int32_t i;
	for(i = (*params).paramcount - 1; i >= 0; --i)
	{
		if(strcmp((*params).params[i], name) == 0) { return (*params).values[i]; }
	}
	return "";
}

/*
 * returns uptime in sec on success, -1 on error
*/
int32_t ncam_get_uptime(void)
{
#if defined(__linux__)
	struct sysinfo uptime;
	if(!sysinfo(&uptime)){
		return (int32_t)uptime.uptime;
	}
	else{
		return -1;
	}
#elif defined(__APPLE__)
	struct timeval boottime;
	size_t len = sizeof(boottime);
	int mib[2] = { CTL_KERN, KERN_BOOTTIME };
	if(sysctl(mib, 2, &boottime, &len, NULL, 0) < 0 ){
		return -1;
	}
	time_t bsec = boottime.tv_sec, csec = time(NULL);

	return difftime(csec, bsec);
#else
	return -1;
#endif
}

#if defined(__linux__)
/*
 * read /proc data into the passed struct pstat
 * returns 0 on success, -1 on error
*/
int8_t get_stats_linux(const pid_t pid, struct pstat* result)
{
	// convert pid to string
	char pid_s[20];
	snprintf(pid_s, sizeof(pid_s), "%d", pid);
	char stat_filepath[30] = "/proc/";
	cs_strncpy(stat_filepath + cs_strlen(stat_filepath), pid_s, sizeof(pid_s));
	cs_strncpy(stat_filepath + cs_strlen(stat_filepath), "/stat", 6);

	FILE *f_pstat = fopen(stat_filepath, "r");
	if (f_pstat == NULL) {
		cs_log("FOPEN ERROR %s",stat_filepath);
		return -1;
	}

	FILE *f_stat = fopen("/proc/stat", "r");
	if (!f_stat) {
		fclose(f_pstat);
		cs_log("ERROR: Can't open /proc/stat for reading: %s", strerror(errno));
		return -1;
	}

	// read values from /proc/pid/stat
	uint64_t rss = 0;
	if (fscanf(f_pstat, "%*d %*s %*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %" SCNd64
				"%" SCNd64 "%" SCNd64 "%" SCNd64 "%*d %*d %*d %*d %*u %" SCNu64 "%" SCNu64,
				&result->utime_ticks,&result->stime_ticks,
				&result->cutime_ticks,&result->cstime_ticks,&result->vsize,
				&rss) != 6)
	{
		fclose(f_pstat);
		fclose(f_stat);
		return -1;
	}
	fclose(f_pstat);
	result->rss = rss * (uint64_t)getpagesize();

	// read+calc cpu total time from /proc/stat
	int64_t cpu_time[10] = {0,0,0,0,0,0,0,0,0,0};
	if (fscanf(f_stat, "%*s %" SCNd64 "%" SCNd64 "%" SCNd64 "%" SCNd64 "%" SCNd64 "%" SCNd64 "%" SCNd64 "%" SCNd64 "%" SCNd64 "%" SCNd64,
				&cpu_time[0], &cpu_time[1], &cpu_time[2], &cpu_time[3],
				&cpu_time[4], &cpu_time[5], &cpu_time[6], &cpu_time[7],
				&cpu_time[8], &cpu_time[9]) < 4)
	{
		fclose(f_stat);
		return -1;
	}
	fclose(f_stat);
	int8_t i;
	result->cpu_total_time = 0;
	// FIXME: On 32 Bit platforms, the single cpu times can overflow quite easily (clock_t from /proc/stat normally refers to a int32 here) resulting in useless calculation results!
	for(i = 0; i < 10; i++) {
		result->cpu_total_time += cpu_time[i];
	}

	// read cached from /proc/meminfo
	uint64_t meminfo_cached = 0;
	FILE *fd = fopen("/proc/meminfo", "r");
	if (fd ) {
		char line[256];
		while(fgets(line, sizeof(line), fd)) {
			if(sscanf(line, "Cached: %" SCNu64 " kB", &meminfo_cached) == 1){
				break;
			}
		}
		fclose(fd);
	}

	// read processes from /proc
	uint info_procs = 0;
	struct dirent **entries = NULL;
	int n = scandir("/proc", &entries, NULL, NULL);
	if(n >= 0)
	{
		while(n--)
		{
			if (entries[n]->d_name[0] > '0' && entries[n]->d_name[0] <= '9') { info_procs++; }
			free(entries[n]);
		}
		free(entries);
	}

	// read cpu/meminfo from sysinfo()
	struct sysinfo info;
	float shiftfloat = (float)(1 << SI_LOAD_SHIFT);
	if (!sysinfo(&info)) {
		uint64_t mem_unit = info.mem_unit ? (uint64_t)info.mem_unit : 1;
		// processes
		result->info_procs = info_procs;
		// cpu load
		result->cpu_avg[0] = (float) info.loads[0] / shiftfloat;
		result->cpu_avg[1] = (float) info.loads[1] / shiftfloat;
		result->cpu_avg[2] = (float) info.loads[2] / shiftfloat;
		// meminfo
		result->mem_total = (uint64_t)info.totalram * mem_unit;
		result->mem_free = (uint64_t)info.freeram * mem_unit;
		result->mem_used = result->mem_total - result->mem_free;
		result->mem_buff = (uint64_t)info.bufferram * mem_unit;
		result->mem_cached = meminfo_cached * 1024;
		result->mem_freem = result->mem_free + result->mem_buff + result->mem_cached;
		result->mem_share = (uint64_t)info.sharedram * mem_unit;
		result->mem_total_swap = (uint64_t)info.totalswap * mem_unit;
		result->mem_free_swap = (uint64_t)info.freeswap * mem_unit;
		result->mem_used_swap = result->mem_total_swap - result->mem_free_swap;
	}

	// set timestamp for function call
	cs_ftime(&result->time_started);

	return 0;
}

/*
* calculates the elapsed CPU usage between 2 measuring points. in percent and stores to cur_usage
*/
void calc_cpu_usage_pct(struct pstat* cur_usage, struct pstat* last_usage)
{
	const double total_time_diff = cur_usage->cpu_total_time - last_usage->cpu_total_time;

	//time difference between cur_usage/last_usage when created / in sec
	cur_usage->gone_refresh = comp_timeb(&cur_usage->time_started, &last_usage->time_started)/1000;

	if(cur_usage->gone_refresh < 1 || total_time_diff <= 0.0){
		//set to N/A since result may provide wrong results (/proc not updated)
		cur_usage->check_available |= (1 << 9);
		cur_usage->check_available |= (1 << 10);
		cur_usage->check_available |= (1 << 11);
	}
	else{
		int64_t cur_ticks = cur_usage->utime_ticks + cur_usage->cutime_ticks;
		int64_t last_ticks = last_usage->utime_ticks + last_usage->cutime_ticks;
		//reset flags if set bevore
		cur_usage->check_available &= ~(1 << 9);
		cur_usage->check_available &= ~(1 << 10);
		cur_usage->check_available &= ~(1 << 11);

		cur_usage->cpu_usage_user = 100.0 * llabs(cur_ticks - last_ticks) / total_time_diff;

		cur_ticks = cur_usage->stime_ticks + cur_usage->cstime_ticks;
		last_ticks = last_usage->stime_ticks + last_usage->cstime_ticks;

		cur_usage->cpu_usage_sys = 100.0 * llabs(cur_ticks - last_ticks) / total_time_diff;
	}
}
#endif

#ifdef WITH_SSL
SSL *cur_ssl(void)
{
	return (SSL *) pthread_getspecific(getssl);
}

/* Locking functions for SSL multithreading */
struct CRYPTO_dynlock_value
{
	pthread_mutex_t mutex;
};

/* function really needs unsigned long to prevent compiler warnings... */
unsigned long SSL_id_function(void)
{
	return ((unsigned long) pthread_self());
}

void SSL_locking_function(int32_t mode, int32_t type, const char *file, int32_t line)
{
	if(mode & CRYPTO_LOCK)
	{
		cs_writelock(__func__, &lock_cs[type]);
	}
	else
	{
		cs_writeunlock(__func__, &lock_cs[type]);
	}
	// just to remove compiler warnings...
	if(file || line) { return; }
}

struct CRYPTO_dynlock_value *SSL_dyn_create_function(const char *file, int32_t line)
{
	struct CRYPTO_dynlock_value *l;
	if(!cs_malloc(&l, sizeof(struct CRYPTO_dynlock_value)))
		{ return NULL; }

	if(pthread_mutex_init(&l->mutex, NULL))
	{
		// Initialization of mutex failed.
		NULLFREE(l);
		return (NULL);
	}

	// just to remove compiler warnings...
	if(file || line) { return l; }
	return l;
}

void SSL_dyn_lock_function(int32_t mode, struct CRYPTO_dynlock_value *l, const char *file, int32_t line)
{
	if(mode & CRYPTO_LOCK)
	{
		SAFE_MUTEX_LOCK(&l->mutex);
	}
	else
	{
		SAFE_MUTEX_UNLOCK(&l->mutex);
	}
	// just to remove compiler warnings...
	if(file || line) { return; }
}

void SSL_dyn_destroy_function(struct CRYPTO_dynlock_value *l, const char *file, int32_t line)
{
	pthread_mutex_destroy(&l->mutex);
	NULLFREE(l);
	// just to remove compiler warnings...
	if(file || line) { return; }
}

#if defined(OPENSSL_NO_EC)
#pragma message "WARNING: OpenSSL was built without support for elliptic curve cryptography (no-ec). Webserver certificate generation at runtime will not work!"
static bool create_certificate(const char *path)
{
	cs_log("generating webserver ssl certificate file %s (%s)", path, "SKIPPED");
	return false;
}
#else
/* add X.509 V3 extensions */
static bool add_ext(X509 *cert, int nid, char *value)
{
	X509_EXTENSION *ex;
	X509V3_CTX ctx;

	X509V3_set_ctx_nodb(&ctx);
	X509V3_set_ctx(&ctx, cert, cert, NULL, NULL, 0);
	ex = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
	if (!ex)
		return false;

	X509_add_ext(cert, ex, -1);
	X509_EXTENSION_free(ex);
	return true;
}

/* Create a self-signed certificate for basic https webif usage */
static bool create_certificate(const char *path)
{
	X509 *pcert = NULL;
	X509_NAME *subject_name = NULL;
	X509_NAME *issuer_name = NULL;
	EVP_PKEY *pkey = NULL;
#if OPENSSL_VERSION_NUMBER < 0x10100000L
	RSA * rsa_key = NULL;
#elif OPENSSL_VERSION_NUMBER < 0x30000000L
	EC_KEY *ec_key = NULL;
#endif
	ASN1_INTEGER *asn1_serial_number;
	BIGNUM *serial_number = NULL;
	char san[256];
	struct utsname buffer;
	bool ret = false;

	const char *cn = !uname(&buffer) ? buffer.nodename : "localhost";
	size_t cn_len = MIN(strlen(cn), 63);

	cs_log("generating webserver ssl certificate file %s (%s)", path,
#if OPENSSL_VERSION_NUMBER < 0x10100000L
	"RSA"
#else
	"ECDSA"
#endif
	);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	pkey = EVP_EC_gen(SN_X9_62_prime256v1); //prime256v1
	if (!pkey)
	{
		cs_log("Error: EVP_EC_gen() failed");
		goto err;
	}
#else
	if (!(pkey = EVP_PKEY_new()))
	{
		cs_log("Error: EVP_PKEY_new() failed");
		goto err;
	}
#if OPENSSL_VERSION_NUMBER < 0x10100000L
	if (!(rsa_key = RSA_generate_key(4096, RSA_F4, NULL, NULL)))
	{
		goto err;
	}
	if (!EVP_PKEY_assign_RSA(pkey, rsa_key))
	{
		goto err;
	}
	rsa_key = NULL;
#else
	if (!(ec_key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1))) //prime256v1
	{
		goto err;
	}
	if (!EC_KEY_generate_key(ec_key))
	{
		goto err;
	}
	if (!EVP_PKEY_assign_EC_KEY(pkey, ec_key))
	{
		goto err;
	}
	ec_key = NULL;
#endif
#endif
	if (!(pcert = X509_new()))
	{
		cs_log("Error: X509_new() failed");
		goto err;
	}
	if (!X509_set_pubkey(pcert, pkey))
	{
		goto err;
	}
	// version
	if (!X509_set_version(pcert, 2L))
	{
		goto err;
	}

	// serialNumber
	if (!(serial_number = BN_new()))
	{
		cs_log("Error: BN_new() failed");
		goto err;
	}
#if OPENSSL_VERSION_NUMBER < 0x10100000L
	if (!BN_pseudo_rand(serial_number, 64, 0, 0))
	{
		goto err;
	}
#else
	if (!BN_rand(serial_number, 64, 0, 0))
	{
		goto err;
	}
#endif
	asn1_serial_number = X509_get_serialNumber(pcert);
	if (!asn1_serial_number)
	{
		goto err;
	}
	if (!BN_to_ASN1_INTEGER(serial_number, asn1_serial_number))
	{
		goto err;
	}

	// subject + issuer
	subject_name = X509_NAME_new();
	issuer_name = X509_NAME_new();
	if (!subject_name || !issuer_name)
	{
		cs_log("Error: X509_NAME_new() failed");
		goto err;
	}
	if (!X509_NAME_add_entry_by_NID(subject_name, NID_commonName, MBSTRING_UTF8, (unsigned char *) cn, cn_len, -1, 0))
	{
		goto err;
	}
	if (!X509_set_subject_name(pcert, subject_name))
	{
		goto err;
	}

	if (!X509_NAME_add_entry_by_NID(issuer_name, NID_commonName, MBSTRING_UTF8, (unsigned char *) cn, cn_len, -1, 0))
	{
		goto err;
	}
	if (!X509_set_issuer_name(pcert, issuer_name))
	{
	goto err;
	}

	// expiration
	X509_gmtime_adj(X509_getm_notBefore(pcert), 0);
	X509_gmtime_adj(X509_getm_notAfter(pcert), CERT_EXPIRY_TIME);

	// X.509 V3 extensions
	add_ext(pcert, NID_basic_constraints, "CA:FALSE" );
	add_ext(pcert, NID_key_usage, "nonRepudiation, digitalSignature, keyEncipherment" );
	add_ext(pcert, NID_ext_key_usage, "clientAuth, serverAuth" );
	snprintf(san, sizeof(san), "DNS:%s, DNS:%s.local, IP:127.0.0.1, IP:::1", cn, cn);
	add_ext(pcert, NID_subject_alt_name, san);

	// sign certificate with private key
	if (!X509_sign(pcert, pkey, EVP_sha256()))
	{
		goto err;
	}
	// write private key and certificate to file with owner-only permissions
	{
		int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (fd < 0)
		{
			cs_log("can't write to file %s", path);
			goto err;
		}
		FILE *pemfile = fdopen(fd, "w");
		if (!pemfile)
		{

			close(fd);
			cs_log("can't write to file %s", path);
			goto err;
		}
		bool write_ok = (PEM_write_PrivateKey(pemfile, pkey, NULL, NULL, 0, NULL, NULL) == 1)
			&& (PEM_write_X509(pemfile, pcert) == 1);
		if (fclose(pemfile) != 0 || !write_ok)
		{
			cs_log("can't write to file %s", path);
			goto err;
		}
		ret = true;
	}

err:
	if (!ret)
	{
		ERR_print_errors_fp(stderr);
	}
	if (subject_name)
	{
		X509_NAME_free(subject_name);
	}
	if (issuer_name)
	{
		X509_NAME_free(issuer_name);
	}

	if (pkey)
	{
		EVP_PKEY_free(pkey);
	}
#if OPENSSL_VERSION_NUMBER < 0x10100000L
	if (rsa_key)
	{
		RSA_free(rsa_key);
	}
#elif OPENSSL_VERSION_NUMBER < 0x30000000L
	if (ec_key)
	{
		EC_KEY_free(ec_key);
	}
#endif
	if (pcert)
	{
		X509_free(pcert);
	}
	if (serial_number)
	{
		BN_free(serial_number);
	}

	return ret;
}
#endif

/* Init necessary structures for SSL in WebIf*/
SSL_CTX *SSL_Webif_Init(void)
{
	SSL_CTX *ctx;

	static const char *cs_cert = "ncam.pem";

#if OPENSSL_VERSION_NUMBER < 0x10100000L
	// set locking callbacks for SSL
	int32_t i, num = CRYPTO_num_locks();
	lock_cs = (CS_MUTEX_LOCK *) OPENSSL_malloc(num * sizeof(CS_MUTEX_LOCK));
	if(!lock_cs)
	{
		cs_log("SSL: Out of memory allocating lock_cs");
		return NULL;
	}

	for(i = 0; i < num; ++i)
	{
		cs_lock_create(__func__, &lock_cs[i], "ssl_lock_cs", 10000);
	}
	/* static lock callbacks */
	CRYPTO_set_id_callback(SSL_id_function);
	CRYPTO_set_locking_callback(SSL_locking_function);
	/* dynamic lock callbacks */
	CRYPTO_set_dynlock_create_callback(SSL_dyn_create_function);
	CRYPTO_set_dynlock_lock_callback(SSL_dyn_lock_function);
	CRYPTO_set_dynlock_destroy_callback(SSL_dyn_destroy_function);
#endif
	ctx = SSL_CTX_new(SSLv23_server_method());
	if(!ctx)
		{ goto out_err; }

#if defined(SSL_CTX_set_ecdh_auto)
		(void) SSL_CTX_set_ecdh_auto(ctx, 1);
#elif defined(EC_PKEY_NO_PARAMETERS) && defined(NID_X9_62_prime256v1)
		EC_KEY *ecdh = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
		if(ecdh)
		{
			SSL_CTX_set_tmp_ecdh(ctx, ecdh);
			EC_KEY_free(ecdh);
		}
#endif

	if(cfg.https_force_secure_mode)
	{
#if OPENSSL_VERSION_NUMBER >= 0x10100000L || defined SSL_CTX_clear_options // makro removed in OpenSSL 1.1.0+
		SSL_CTX_clear_options(ctx, SSL_OP_ALL); //we CLEAR all bug workarounds! This is for security reason
#else
		cs_log("WARNING: You enabled to force secure HTTPS but your system does not support to clear the ssl workarounds! SSL security will be reduced!");
#endif
	}

#if OPENSSL_VERSION_NUMBER >= 0x10100000L
	SSL_CTX_set_min_proto_version(ctx, cfg.https_force_secure_mode ? TLS1_2_VERSION : TLS1_VERSION);
#elif defined SSL_OP_NO_TLSv1_1
	SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1);
#else
	SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3);
#endif

	char path[128];

	if(!cfg.http_cert)
		{ get_config_filename(path, sizeof(path), cs_cert); }
	else
		{ cs_strncpy(path, cfg.http_cert, sizeof(path)); }

	if(!file_exists(path) && cfg.https_auto_create_cert) //generate a ready-to-use SSL certificate if no certificate file is available
	{
		if(!create_certificate(path))
		{
			goto out_err;
		}
	}

	if(SSL_CTX_use_certificate_chain_file(ctx, path) <=0)
		goto out_err;

	if(SSL_CTX_use_PrivateKey_file(ctx, path, SSL_FILETYPE_PEM) <= 0)
		goto out_err;

	if(!SSL_CTX_check_private_key(ctx))
	{
		cs_log("SSL: Private key does not match the certificate public key");
		goto out_err;
	}

	cs_log("loading ssl certificate file %s", path);
	return ctx;

out_err:
	ERR_print_errors_fp(stderr);
#if OPENSSL_VERSION_NUMBER < 0x1010005fL
    // fix build "OpenSSL 1.1.0e  16 Feb 2017"
	ERR_remove_state(0);
#endif
	if(ctx) { SSL_CTX_free(ctx); }
	return NULL;
}
#endif

#endif
