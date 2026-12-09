#define MODULE_LOG_PREFIX "webif"

#include "globals.h"

#ifdef WEBIF
//
// NCam HTTP server module
//
#include <locale.h>
#include "cscrypt/md5.h"
#include "module-anticasc.h"
#include "module-cacheex.h"
#include "module-cccam.h"
#include "module-cccam-data.h"
#include "module-dvbapi.h"
#include "module-newcamd.h"
#include "module-stat.h"
#include "module-webif.h"
#include "module-webif-lib.h"
#include "module-webif-tpl.h"
#include "ncam-conf-mk.h"
#include "ncam-config.h"
#include "ncam-conf.h"
#include "ncam-files.h"
#include "ncam-garbage.h"
#include "ncam-cache.h"
#include "ncam-client.h"
#include "ncam-lock.h"
#include "ncam-net.h"
#include "ncam-reader.h"
#include "ncam-string.h"
#include "ncam-time.h"
#include "ncam-work.h"
#ifdef MODULE_GBOX
#include "module-gbox-sms.h"
#include "module-gbox.h"
#include "module-gbox-cards.h"
#endif

extern const struct s_cardreader *cardreaders[];
extern char cs_confdir[];
extern uint32_t ecmcwcache_size;
extern uint8_t cs_http_use_utf8;
extern uint32_t cfg_sidtab_generation;
extern int32_t exit_oscam;
extern uint8_t cacheex_peer_id[8];

extern char *entitlement_type[];
extern char *RDR_CD_TXT[];

int32_t ssl_active = 0;
char noncekey[33];
pthread_key_t getkeepalive;
static pthread_key_t getip;
static CS_MUTEX_LOCK http_lock;
#ifdef WITH_SSL
pthread_key_t getssl;
CS_MUTEX_LOCK *lock_cs;
#endif

static void webif_add_client_proto(struct templatevars *vars, struct s_client *cl, const char *proto, int8_t apicall);

static uint8_t useLocal = 1;
#define PRINTF_LOCAL_D useLocal ? "%'d" : "%d"
#define PRINTF_LOCAL_U useLocal ? "%'u" : "%u"
#define PRINTF_LOCAL_F useLocal ? "%'.0f" : "%.0f"
#define PRINTF_LOCAL_MB useLocal ? "%'.2f MB" : "%.2f MB"

static int8_t httpthread_running = 0;
static pthread_t httpthread;
static int32_t sock;
#define WEBIF_MAX_WORKERS 64
static pthread_mutex_t webif_worker_lock = PTHREAD_MUTEX_INITIALIZER;
static int32_t webif_active_workers = 0;

static int8_t webif_worker_acquire(void)
{
	int8_t acquired = 0;
	SAFE_MUTEX_LOCK(&webif_worker_lock);
	if(webif_active_workers < WEBIF_MAX_WORKERS)
	{
		webif_active_workers++;
		acquired = 1;
	}
	SAFE_MUTEX_UNLOCK(&webif_worker_lock);
	return acquired;
}

static void webif_worker_release(void)
{
	SAFE_MUTEX_LOCK(&webif_worker_lock);
	if(webif_active_workers > 0)
		{ webif_active_workers--; }
	SAFE_MUTEX_UNLOCK(&webif_worker_lock);
}
enum refreshtypes { REFR_ACCOUNTS, REFR_READERS, REFR_CLIENTS, REFR_SERVER, REFR_ANTICASC, REFR_SERVICES };

static void setWebifTCPTimeouts(int32_t fd)
{
	struct timeval tv;
	tv.tv_sec = 10;
	tv.tv_usec = 0;

	if(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(struct timeval)) && errno != EBADF)
	{
		cs_log("WebIf: Setting SO_RCVTIMEO failed, errno=%d, %s", errno, strerror(errno));
	}

	if(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(struct timeval)) && errno != EBADF)
	{
		cs_log("WebIf: Setting SO_SNDTIMEO failed, errno=%d, %s", errno, strerror(errno));
	}

#if defined(TCP_USER_TIMEOUT)
	int32_t timeout = 10000; // RFC 5482 user timeout in milliseconds
	if(setsockopt(fd, SOL_TCP, TCP_USER_TIMEOUT, (char *)&timeout, sizeof(timeout)) && errno != EBADF)
	{
		cs_log("WebIf: Setting TCP_USER_TIMEOUT failed, errno=%d, %s", errno, strerror(errno));
	}
#endif
}

//initialize structs for calculating cpu-usage depending on time between refresh of status_page
static struct pstat p_stat_cur;
static struct pstat p_stat_old;

static bool use_srvid2 = false;

static int32_t webif_group_input_maxlength(void)
{
	int32_t i;
	int32_t length = 0;

	for(i = 1; i <= GROUP_BITS; ++i)
	{
		if(i > 1)
		{
			++length;
		}

		if(i >= 100)
		{
			length += 3;
		}
		else if(i >= 10)
		{
			length += 2;
		}
		else
		{
			++length;
		}
	}

	return length;
}

static void tpl_add_group_limit_vars(struct templatevars *vars)
{
	tpl_printf(vars, TPLADD, "GROUPMAX", "%d", GROUP_BITS);
	tpl_printf(vars, TPLADD, "GROUPMAXINPUT", "%d", webif_group_input_maxlength());
}

/* constants for menuactivating */
#define MNU_STATUS           0
#define MNU_LIVELOG          1
#define MNU_CONFIG           2
#define MNU_READERS          3
#define MNU_USERS            4
#define MNU_SERVICES         5
#define MNU_FILES            6
#define MNU_FAILBAN          7
#define MNU_CACHEEX          8
#define MNU_SCRIPT           9
#define MNU_SHUTDOWN        10
#define MNU_TOTAL_ITEMS     11 // sum of items above

/* constants for config.html submenuactivating */
#define MNU_CFG_GLOBAL       0
#define MNU_CFG_ANTICASC     1
#define MNU_CFG_CACHE        2
#define MNU_CFG_LOADBAL      3
#define MNU_CFG_CAMD33       4
#define MNU_CFG_CAMD35       5
#define MNU_CFG_CAMD35TCP    6
#define MNU_CFG_CCCAM        7
#define MNU_CFG_NEWCAMD      8
#define MNU_CFG_GBOX         9
#define MNU_CFG_RADEGAST    10
#define MNU_CFG_SCAM        11
#define MNU_CFG_SERIAL      12
#define MNU_CFG_DVBAPI      13
#define MNU_CFG_LCD         14
#define MNU_CFG_MONITOR     15
#define MNU_CFG_WEBIF       16
#define MNU_CFG_STREAMRELAY 17

/* constants for files.html submenuactivating */
#define MNU_CFG_FVERSION     0
#define MNU_CFG_FCONF        1
#define MNU_CFG_FUSER        2
#define MNU_CFG_FSERVER      3
#define MNU_CFG_FSRVID       4
#define MNU_CFG_FDVBAPI      5
#define MNU_CFG_FACLOG       6
#define MNU_CFG_FLOGFILE     7
#define MNU_CFG_FUSERFILE    8
#define MNU_CFG_FSERVICES    9
#define MNU_CFG_FPROVID     10
#define MNU_CFG_FTIERS      11
#define MNU_CFG_FRATELIMIT  12
#define MNU_CFG_FWHITELIST  13
#define MNU_CFG_FSRVID2     14
#define MNU_CFG_FFAKECWS    15
#define MNU_CFG_FCSS        16
#define MNU_CFG_FTWIN       17
#define MNU_CFG_FKEYCW      18

/* constants for files.html for GBOX submenuactivating */
#define MNU_GBX_FSCINF      19
#define MNU_GBX_FSHRINF     20
#define MNU_GBX_FSHRONL     21
#define MNU_GBX_FVERS       22
#define MNU_GBX_FATTACK     23
#define MNU_GBX_FSMSLOG     24
#define MNU_GBX_FSMSACK     25
#define MNU_GBX_FSMSNACK    26
#define MNU_GBX_FSTAINF     27
#define MNU_GBX_FEXPINF     28
#define MNU_GBX_INFOLOG     29
#define MNU_CFG_CCCAMCFG    30
#define MNU_CFG_FSOFTCAMKEY 31
#define MNU_CFG_FS          32
#define MNU_CFG_TASK        33

#define MNU_CFG_TOTAL_ITEMS 34 // sum of items above. Use it for "All inactive" in function calls too.

static void set_status_info_var(struct templatevars *vars, char *varname, int no_data, char *fmt, double value)
{
	if (no_data)
		tpl_addVar(vars, TPLADD, varname, "N/A");
	else
		tpl_printf(vars, TPLADD, varname, fmt, value);
}

/*
* Creates vars Memory/CPU/NCAM info in for status_page
* if check_available == 0 N/A will be displayed
* Bit mapping
* mem	0 total, 1 used & free, 2 buff, cached & free incl. buff, 3 share
* swap	4 total, 5 used & free,
* proc	6 count
* cpu	7 load
* ncam	8 vsize & rssize, 9 cpu user, 10 cpu sys, 11 cpu sum, 12 cpu refreshtime
* unused 13 - 15
*/
static void set_status_info(struct templatevars *vars, struct pstat stats){
	set_status_info_var(vars, "MEM_CUR_TOTAL",  stats.check_available & (1 << 0), PRINTF_LOCAL_MB , (double)stats.mem_total/(1024.0*1024.0));
	set_status_info_var(vars, "MEM_CUR_FREE",   stats.check_available & (1 << 1), PRINTF_LOCAL_MB , (double)stats.mem_free/(1024.0*1024.0));
	set_status_info_var(vars, "MEM_CUR_USED",   stats.check_available & (1 << 1), PRINTF_LOCAL_MB , (double)stats.mem_used/(1024.0*1024.0));
	set_status_info_var(vars, "MEM_CUR_BUFF",   stats.check_available & (1 << 2), PRINTF_LOCAL_MB , (double)stats.mem_buff/(1024.0*1024.0));
	set_status_info_var(vars, "MEM_CUR_CACHED", stats.check_available & (1 << 2), PRINTF_LOCAL_MB , (double)stats.mem_cached/(1024.0*1024.0));
	set_status_info_var(vars, "MEM_CUR_FREEM",  stats.check_available & (1 << 2), PRINTF_LOCAL_MB , (double)stats.mem_freem/(1024.0*1024.0));
	set_status_info_var(vars, "MEM_CUR_SHARE",  stats.check_available & (1 << 3), PRINTF_LOCAL_MB , (double)stats.mem_share/(1024.0*1024.0));
	set_status_info_var(vars, "MEM_CUR_TOTSW",  stats.check_available & (1 << 4), PRINTF_LOCAL_MB , (double)stats.mem_total_swap/(1024.0*1024.0));
	set_status_info_var(vars, "MEM_CUR_FRESW",  stats.check_available & (1 << 5), PRINTF_LOCAL_MB , (double)stats.mem_free_swap/(1024.0*1024.0));
	set_status_info_var(vars, "MEM_CUR_USESW",  stats.check_available & (1 << 5), PRINTF_LOCAL_MB , (double)stats.mem_used_swap/(1024.0*1024.0));

	set_status_info_var(vars, "SERVER_PROCS",   stats.check_available & (1 << 6), PRINTF_LOCAL_F , stats.info_procs);

	set_status_info_var(vars, "CPU_LOAD_0",     stats.check_available & (1 << 7), "%.2f"     , stats.cpu_avg[0]);
	set_status_info_var(vars, "CPU_LOAD_1",     stats.check_available & (1 << 7), "%.2f"     , stats.cpu_avg[1]);
	set_status_info_var(vars, "CPU_LOAD_2",     stats.check_available & (1 << 7), "%.2f"     , stats.cpu_avg[2]);

	set_status_info_var(vars, "NCAM_VMSIZE",   stats.check_available & (1 << 8), PRINTF_LOCAL_MB , (double)stats.vsize/(1024.0*1024.0));
	set_status_info_var(vars, "NCAM_RSSSIZE",  stats.check_available & (1 << 8), PRINTF_LOCAL_MB , (double)stats.rss/(1024.0*1024.0));
	set_status_info_var(vars, "NCAM_CPU_USER", stats.check_available & (1 << 9), "%.2f %%" , stats.cpu_usage_user);
	set_status_info_var(vars, "NCAM_CPU_SYS",  stats.check_available & (1 << 10), "%.2f %%" , stats.cpu_usage_sys);
	double sum_cpu = stats.cpu_usage_sys + stats.cpu_usage_user;
	set_status_info_var(vars, "NCAM_CPU_SUM", stats.check_available & (1 << 11), "%.2f %%"  , sum_cpu);

	if (stats.check_available & (1 << 12))
	{
		tpl_addVar(vars, TPLADD, "NCAM_REFRESH" , "N/A");
	}
	else
	{
		tpl_printf(vars, TPLADD, "NCAM_REFRESH" , "%02"PRId64":%02"PRId64":%02"PRId64"h",
			stats.gone_refresh / 3600,
			(stats.gone_refresh / 60) % 60,
			stats.gone_refresh % 60);
	}
}

static void clear_account_stats(struct s_auth *account)
{
	account->cwfound = 0;
	account->cwcache = 0;
	account->cwnot = 0;
	account->cwtun = 0;
	account->cwignored  = 0;
	account->cwtout = 0;
	account->emmok = 0;
	account->emmnok = 0;
#ifdef CW_CYCLE_CHECK
	account->cwcycledchecked = 0;
	account->cwcycledok = 0;
	account->cwcyclednok = 0;
	account->cwcycledign = 0;
#endif
	cacheex_clear_account_stats(account);
}

static void clear_all_account_stats(void)
{
	struct s_auth *account = cfg.account;
	while(account)
	{
		clear_account_stats(account);
		account = account->next;
	}
}

#ifdef CS_CACHEEX
static void cacheex_clear_all_stats(void)
{
	struct s_auth *account = cfg.account;
	while(account)
	{
		cacheex_clear_account_stats(account);
		account = account->next;
	}
	struct s_client *cl;
	cs_readlock(__func__, &clientlist_lock);
	for(cl = first_client->next; cl ; cl = cl->next)
	{
		cacheex_clear_client_stats(cl);
		ll_clear_data(cl->ll_cacheex_stats);
	}
	cs_readunlock(__func__, &clientlist_lock);
	cacheex_clear_client_stats(first_client);
}
#endif

static void clear_info_clients_stats(void)
{
	first_client->cwfound = 0;
	first_client->cwcache = 0;
	first_client->cwnot = 0;
	first_client->cwtun = 0;
	first_client->cwignored = 0;
	first_client->cwtout = 0;
	first_client->emmok = 0;
	first_client->emmnok = 0;
	cacheex_clear_client_stats(first_client);
}

static void clear_info_readers_stats(void)
{
	int8_t i;
	cs_writelock(__func__, &readerlist_lock);
	LL_ITER itr = ll_iter_create(configured_readers);
	struct s_reader *rdr;
	while((rdr = ll_iter_next(&itr)))
	{
		rdr->webif_ecmsok = 0;
		rdr->webif_ecmsnok = 0;
		rdr->webif_ecmstout = 0;
		rdr->webif_ecmsfilteredhead = 0;
		rdr->webif_ecmsfilteredlen = 0;

		for(i = 0; i < 4; i++)
		{
			rdr->webif_emmerror[i] = 0;
			rdr->webif_emmwritten[i] = 0;
			rdr->webif_emmskipped[i] = 0;
			rdr->webif_emmblocked[i] = 0;
		}
	}
	cs_writeunlock(__func__, &readerlist_lock);
}

static void set_ecm_info(struct templatevars * vars)
{
	//if one of the stats overloaded, reset all stats!
	if(first_client->cwfound<0
	  || first_client->cwnot<0
	  || first_client->cwignored<0
	  || first_client->cwtout<0
	  || first_client->cwcache<0
	  || first_client->cwtun<0
	  || first_client->emmok<0
	  || first_client->emmnok<0
#ifdef CS_CACHEEX
	  || first_client->cwcacheexgot<0
	  || first_client->cwcacheexpush<0
	  || first_client->cwcacheexhit<0
#ifdef CS_CACHEEX_AIO
	  || first_client->cwcacheexgotlg<0
	  || first_client->cwcacheexpushlg<0
#endif
#endif
	){
		clear_info_clients_stats();
	}
	//end reset stats

	int ecm = 0, emm = 0;
	double ecmsum = first_client->cwfound + first_client->cwcache + first_client->cwnot + first_client->cwtout; //dont count TUN its included
	if(ecmsum < 1) {ecmsum = 1; ecm = 1;}
	double ecmpos = first_client->cwfound + first_client->cwcache; // dont count TUN its included
	if(ecmpos < 1) {ecmpos = 1;}
	double ecmneg = first_client->cwnot + first_client->cwtout;  //dont count IGN its not part of neagtiv
	if(ecmneg < 1) {ecmneg = 1;}
	double emmsum = first_client->emmok + first_client->emmnok;
	if(emmsum < 1) {emmsum = 1; emm = 1;}

	tpl_printf(vars, TPLADD, "TOTAL_ECM_MIN", "%d", first_client->n_request[0]);
	tpl_printf(vars, TPLADD, "TOTAL_CW", PRINTF_LOCAL_F, !ecm ? ecmsum : 0);
	tpl_printf(vars, TPLADD, "TOTAL_CWOK", PRINTF_LOCAL_F, (double)first_client->cwfound);
	tpl_printf(vars, TPLADD, "TOTAL_CWNOK", PRINTF_LOCAL_F, (double)first_client->cwnot);
	tpl_printf(vars, TPLADD, "TOTAL_CWIGN", PRINTF_LOCAL_F, (double)first_client->cwignored);
	tpl_printf(vars, TPLADD, "TOTAL_CWTOUT", PRINTF_LOCAL_F, (double)first_client->cwtout);
	tpl_printf(vars, TPLADD, "TOTAL_CWCACHE", PRINTF_LOCAL_F, (double)first_client->cwcache);
	tpl_printf(vars, TPLADD, "TOTAL_CWTUN", PRINTF_LOCAL_F, (double)first_client->cwtun);
	tpl_printf(vars, TPLADD, "TOTAL_CWPOS", PRINTF_LOCAL_F, (double)first_client->cwfound + (double)first_client->cwcache);
	tpl_printf(vars, TPLADD, "TOTAL_CWNEG", PRINTF_LOCAL_F, (double)first_client->cwnot + (double)first_client->cwtout);
	tpl_printf(vars, TPLADD, "TOTAL_EM", PRINTF_LOCAL_F, !emm ? emmsum : 0);
	tpl_printf(vars, TPLADD, "TOTAL_EMOK", PRINTF_LOCAL_F, (double)first_client->emmok);
	tpl_printf(vars, TPLADD, "TOTAL_EMNOK", PRINTF_LOCAL_F, (double)first_client->emmnok);
	tpl_printf(vars, TPLADD, "REL_CWOK", "%.2f", (double)first_client->cwfound * 100 / ecmsum);
	tpl_printf(vars, TPLADD, "REL_CWNOK", "%.2f", (double)first_client->cwnot * 100 / ecmsum);
	//tpl_printf(vars, TPLADD, "REL_CWIGN", "%.2f", (double)first_client->cwignored * 100 / ecmsum);
	tpl_printf(vars, TPLADD, "REL_CWTOUT", "%.2f", (double)first_client->cwtout * 100 / ecmsum);
	tpl_printf(vars, TPLADD, "REL_CWCACHE", "%.2f", (double)first_client->cwcache * 100 / ecmsum);
	tpl_printf(vars, TPLADD, "REL_CWTUN", "%.2f", (double)first_client->cwtun * 100 / ecmsum);
	tpl_printf(vars, TPLADD, "REL_CWPOS", "%.2f", (double)(first_client->cwfound + first_client->cwcache) * 100 / ecmsum);
	tpl_printf(vars, TPLADD, "REL_CWNEG", "%.2f", (double)(first_client->cwnot + first_client->cwtout) * 100 / ecmsum);
	tpl_printf(vars, TPLADD, "REL_EMOK", "%.2f", (double)first_client->emmok * 100 / emmsum);
	tpl_printf(vars, TPLADD, "REL_EMNOK", "%.2f", (double)first_client->emmnok * 100 / emmsum);
	tpl_printf(vars, TPLADD, "REL_CWPOSOK", "%.2f", (double)first_client->cwfound * 100 / ecmpos);
	tpl_printf(vars, TPLADD, "REL_CWPOSCACHE", "%.2f", (double)first_client->cwcache * 100 / ecmpos);
	tpl_printf(vars, TPLADD, "REL_CWNEGNOK", "%.2f", (double)first_client->cwnot * 100 / ecmneg);
	//tpl_printf(vars, TPLADD, "REL_CWNEGIGN", "%.2f", (double)first_client->cwignored * 100 / ecmneg);
	tpl_printf(vars, TPLADD, "REL_CWNEGTOUT", "%.2f", (double)first_client->cwtout * 100 / ecmneg);

	double totalrdrneg = 0, totalrdrpos = 0;
	double totalrdrok = 0, totalrdrnok = 0, totalrdrtout = 0;
	double flen = 0, fhead = 0;
	double teruk = 0, terg = 0, ters = 0, teruq = 0;
	double twruk = 0, twrg = 0, twrs = 0, twruq = 0;
	double tskuk = 0, tskg = 0, tsks = 0, tskuq = 0;
	double tbluk = 0, tblg = 0, tbls = 0, tbluq = 0;

	cs_readlock(__func__, &readerlist_lock);
	LL_ITER itr = ll_iter_create(configured_readers);
	struct s_reader *rdr;
	while((rdr = ll_iter_next(&itr)))
	{
		totalrdrok += rdr->webif_ecmsok;
		totalrdrnok += rdr->webif_ecmsnok;
		totalrdrtout += rdr->webif_ecmstout;

		flen += rdr->webif_ecmsfilteredlen;
		fhead += rdr->webif_ecmsfilteredhead;

		teruk += rdr->webif_emmerror[0];
		teruq += rdr->webif_emmerror[1];
		ters += rdr->webif_emmerror[2];
		terg += rdr->webif_emmerror[3];

		twruk += rdr->webif_emmwritten[0];
		twruq += rdr->webif_emmwritten[1];
		twrs += rdr->webif_emmwritten[2];
		twrg += rdr->webif_emmwritten[3];

		tskuk += rdr->webif_emmskipped[0];
		tskuq += rdr->webif_emmskipped[1];
		tsks += rdr->webif_emmskipped[2];
		tskg += rdr->webif_emmskipped[3];

		tbluk += rdr->webif_emmblocked[0];
		tbluq += rdr->webif_emmblocked[1];
		tbls += rdr->webif_emmblocked[2];
		tblg += rdr->webif_emmblocked[3];
	}
	cs_readunlock(__func__, &readerlist_lock);

	totalrdrneg = totalrdrnok + totalrdrtout;
	totalrdrpos = totalrdrok;
	ecmsum = totalrdrok + totalrdrnok + totalrdrtout;

	tpl_printf(vars, TPLADD, "TOTAL_CWOK_READERS", PRINTF_LOCAL_F, totalrdrok);
	tpl_printf(vars, TPLADD, "TOTAL_CWNOK_READERS", PRINTF_LOCAL_F, totalrdrnok);
	tpl_printf(vars, TPLADD, "TOTAL_CWTOUT_READERS", PRINTF_LOCAL_F, totalrdrtout);
	tpl_printf(vars, TPLADD, "REL_CWOK_READERS", "%.2f", ecmsum ? totalrdrok * 100 / ecmsum : 0);
	tpl_printf(vars, TPLADD, "REL_CWNOK_READERS", "%.2f", ecmsum ? totalrdrnok * 100 / ecmsum : 0);
	tpl_printf(vars, TPLADD, "REL_CWTOUT_READERS", "%.2f", ecmsum ? totalrdrtout * 100 / ecmsum : 0);
	tpl_printf(vars, TPLADD, "TOTAL_CWPOS_READERS", PRINTF_LOCAL_F, totalrdrpos);
	tpl_printf(vars, TPLADD, "TOTAL_CWNEG_READERS", PRINTF_LOCAL_F, totalrdrneg);
	tpl_printf(vars, TPLADD, "REL_CWPOS_READERS", "%.2f", ecmsum ? totalrdrpos * 100 / ecmsum : 0);
	tpl_printf(vars, TPLADD, "REL_CWNEG_READERS", "%.2f", ecmsum ? totalrdrneg * 100 / ecmsum : 0);
	tpl_printf(vars, TPLADD, "TOTAL_ELENR", PRINTF_LOCAL_F, flen);
	tpl_printf(vars, TPLADD, "TOTAL_EHEADR", PRINTF_LOCAL_F, fhead);
	tpl_printf(vars, TPLADD, "TOTAL_SUM_ALL_READERS_ECM", PRINTF_LOCAL_F, ecmsum);

	tpl_printf(vars, TPLADD, "TOTAL_EMMERRORUK_READERS", PRINTF_LOCAL_F, teruk);
	tpl_printf(vars, TPLADD, "TOTAL_EMMERRORG_READERS", PRINTF_LOCAL_F, terg);
	tpl_printf(vars, TPLADD, "TOTAL_EMMERRORS_READERS", PRINTF_LOCAL_F, ters);
	tpl_printf(vars, TPLADD, "TOTAL_EMMERRORUQ_READERS", PRINTF_LOCAL_F, teruq);
	tpl_printf(vars, TPLADD, "TOTAL_EMMWRITTENUK_READERS", PRINTF_LOCAL_F, twruk);
	tpl_printf(vars, TPLADD, "TOTAL_EMMWRITTENG_READERS", PRINTF_LOCAL_F, twrg);
	tpl_printf(vars, TPLADD, "TOTAL_EMMWRITTENS_READERS", PRINTF_LOCAL_F, twrs);
	tpl_printf(vars, TPLADD, "TOTAL_EMMWRITTENUQ_READERS", PRINTF_LOCAL_F, twruq);
	tpl_printf(vars, TPLADD, "TOTAL_EMMSKIPPEDUK_READERS", PRINTF_LOCAL_F, tskuk);
	tpl_printf(vars, TPLADD, "TOTAL_EMMSKIPPEDG_READERS", PRINTF_LOCAL_F, tskg);
	tpl_printf(vars, TPLADD, "TOTAL_EMMSKIPPEDS_READERS", PRINTF_LOCAL_F, tsks);
	tpl_printf(vars, TPLADD, "TOTAL_EMMSKIPPEDUQ_READERS", PRINTF_LOCAL_F, tskuq);
	tpl_printf(vars, TPLADD, "TOTAL_EMMBLOCKEDUK_READERS", PRINTF_LOCAL_F, tbluk);
	tpl_printf(vars, TPLADD, "TOTAL_EMMBLOCKEDG_READERS", PRINTF_LOCAL_F, tblg);
	tpl_printf(vars, TPLADD, "TOTAL_EMMBLOCKEDS_READERS", PRINTF_LOCAL_F, tbls);
	tpl_printf(vars, TPLADD, "TOTAL_EMMBLOCKEDUQ_READERS", PRINTF_LOCAL_F, tbluq);

	emmsum = teruk + terg + ters + teruq + twruk + twrg + twrs + twruq + tskuk + tskg + tsks + tskuq + tbluk + tblg + tbls + tbluq;

	tpl_printf(vars, TPLADD, "TOTAL_SUM_ALL_READERS_EMM", PRINTF_LOCAL_F, emmsum);
}

static void refresh_ncam(enum refreshtypes refreshtype)
{

	switch(refreshtype)
	{
	case REFR_ACCOUNTS:
		cs_log("Refresh Accounts requested by WebIF from %s", cs_inet_ntoa(GET_IP()));
		cs_accounts_chk();
		break;

	case REFR_READERS:
		cs_log("Refresh Readers requested by WebIF from %s", cs_inet_ntoa(GET_IP()));
		reload_readerdb();
		break;

	case REFR_CLIENTS:
		cs_log("Refresh Clients requested by WebIF from %s", cs_inet_ntoa(GET_IP()));
		cs_reinit_clients(cfg.account);
		break;

	case REFR_SERVER:
		cs_log("Refresh Server requested by WebIF from %s", cs_inet_ntoa(GET_IP()));
		//kill(first_client->pid, SIGHUP);
		//todo how I can refresh the server after global settings
		break;

	case REFR_SERVICES:
		cs_log("Refresh Services requested by WebIF from %s", cs_inet_ntoa(GET_IP()));
		//init_sidtab();
		cs_accounts_chk();
		break;

#ifdef CS_ANTICASC
	case REFR_ANTICASC:
		cs_log("Refresh Anticascading requested by WebIF from %s", cs_inet_ntoa(GET_IP()));
		ac_init_stat();
		struct s_client *cl;
		struct s_auth *account;
		cs_readlock(__func__, &clientlist_lock);
		for(cl = first_client->next; cl ; cl = cl->next)
		{
			if(cl->typ == 'c' && (account = cl->account))
			{
				cl->ac_limit   = (account->ac_users * 100 + 80) * cfg.ac_stime;
			}
		}
		cs_readunlock(__func__, &clientlist_lock);
		break;
#endif
	default:
		break;
	}
}
/*
 * load historical values from ringbuffer and return it in the right order
 * as string. Value should be freed with free_mk_t()
 */
static char *get_ecm_historystring(struct s_client *cl)
{

	if(cl)
	{
		int32_t k, i, pos = 0, needed = 1, v;
		char *value, *dot = "";
		int32_t ptr = cl->cwlastresptimes_last;

		needed = CS_ECM_RINGBUFFER_MAX * 12 + 1; //signed int + delimiter + NUL
		if(!cs_malloc(&value, needed)) { return ""; }

		k = ptr + 1;
		for(i = 0; i < CS_ECM_RINGBUFFER_MAX; i++)
		{
			if(k >= CS_ECM_RINGBUFFER_MAX)
				{ k = 0; }
			v = cl->cwlastresptimes[k].duration;
			if(v > 0 && v < (int32_t)cfg.ctimeout * 5)
			{
				int32_t written = snprintf(value + pos, (size_t)(needed - pos), "%s%d", dot, v);
				if(written < 0 || written >= needed - pos) { break; }
				pos += written;
				dot = ",";
			}
			k++;
		}
		if(pos == 0)
		{
			NULLFREE(value);
			return "";
		}
		else { return value; }

	}
	else
	{
		return "";
	}
}

static char *get_ecm_fullhistorystring(struct s_client *cl)
{

	if(cl)
	{
		int32_t k, i, pos = 0, needed = 1, v;
		char *value, *dot = "";
		int32_t ptr = cl->cwlastresptimes_last;

		needed = CS_ECM_RINGBUFFER_MAX * 40 + 1; //duration:rc:timestamp + delimiter + NUL
		if(!cs_malloc(&value, needed)) { return ""; }

		k = ptr + 1;
		for(i = 0; i < CS_ECM_RINGBUFFER_MAX; i++)
		{
			if(k >= CS_ECM_RINGBUFFER_MAX)
				{ k = 0; }
			v = cl->cwlastresptimes[k].duration;
			if(v > 0 && v < (int32_t)cfg.ctimeout * 5)
			{
				int32_t written = snprintf(value + pos, (size_t)(needed - pos), "%s%d:%d:%" PRId64, dot, cl->cwlastresptimes[k].duration, cl->cwlastresptimes[k].rc, (int64_t)cl->cwlastresptimes[k].timestamp);
				if(written < 0 || written >= needed - pos) { break; }
				pos += written;
				dot = ",";
			}
			k++;
		}

		if(pos == 0)
		{
			NULLFREE(value);
			return "";
		}
		return (value);

	}
	else
	{
		return "";
	}
}

/*
 * Set the active menu to a different CSS class
 */
static void setActiveMenu(struct templatevars *vars, int8_t active)
{
	int8_t i;
	for(i = 0; i < MNU_TOTAL_ITEMS; i++)
	{
		tpl_printf(vars, TPLADD, "TMP", "MENUACTIVE%d", i);
		if(i == active)
			{ tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "menu_selected"); }
		else
			{ tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "menu"); }
	}
#ifdef WEBIF_LIVELOG
			tpl_addVar(vars, TPLADD, "LOGPAGEMENU", tpl_getTpl(vars, "LOGMENU"));
#endif
}

/*
 * Set the active submenu to a different CSS class
 */
static void setActiveSubMenu(struct templatevars *vars, int8_t active)
{
	int8_t i;
	for(i = 0; i < MNU_CFG_TOTAL_ITEMS; i++)
	{
		tpl_printf(vars, TPLADD, "TMP", "CMENUACTIVE%d", i);
		if(i == active)
			{ tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "configmenu_selected"); }
		else
			{ tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "configmenu"); }
	}
}

static bool webif_deny_readonly(struct templatevars *vars)
{
	if(cfg.http_readonly)
	{
		tpl_addMsg(vars, "WebIf is in readonly mode. No changes are possible!");
		return true;
	}
	return false;
}

static void webif_save_config(char *section, struct templatevars *vars, struct uriparams *params)
{
	if(!streq(getParam(params, "action"), "execute"))
		{ return; }
	if(webif_deny_readonly(vars))
		{ return; }
	int i;
	int cnt = (*params).paramcount;
	if(streq(section, "webif"))
	{
		bool new_has_user = (cfg.http_user != NULL);
		bool new_has_pwd = (cfg.http_pwd != NULL);
		for(i = 0; i < cnt; i++)
		{
			char *token = (*params).params[i];
			char *value = (*params).values[i];
			if(strcasecmp(token, "httpuser") == 0)
				{ new_has_user = (cs_strlen(trim(value)) > 0); }
			else if(strcasecmp(token, "httppwd") == 0)
				{ new_has_pwd = (cs_strlen(trim(value)) > 0); }
		}
		if(new_has_user != new_has_pwd)
		{
			tpl_addMsg(vars, "ERROR: Both httpuser and httppwd must be set together (or both left empty). Configuration was not saved.");
			return;
		}
	}
	for(i = 0; i < cnt; i++)
	{
		char *token = (*params).params[i];
		char *value = (*params).values[i];
		if(!streq(token, "part") && !streq(token, "action"))
			{ config_set(section, token, value); }
	}
	if(write_config() == 0)
	{
		tpl_addMsg(vars, "Configuration was saved.");
		enum refreshtypes ref_type = REFR_SERVER;
		if(streq(getParam(params, "part"), "anticasc"))
			{ ref_type = REFR_ANTICASC; }
		refresh_ncam(ref_type);
	}
	else
	{
		tpl_addMsg(vars, "ERROR: Failed to write config file!!!");
	}
}

static char *send_ncam_config_global(struct templatevars *vars, struct uriparams *params)
{
	setActiveSubMenu(vars, MNU_CFG_GLOBAL);

	webif_save_config("global", vars, params);

	if(IP_ISSET(cfg.srvip))
		{ tpl_addVar(vars, TPLADD, "SERVERIP", cs_inet_ntoa(cfg.srvip)); }
	tpl_printf(vars, TPLADD, "NICE", "%d", cfg.nice);
	tpl_printf(vars, TPLADD, "BINDWAIT", "%d", cfg.bindwait);

	tpl_printf(vars, TPLADD, "TMP", "NETPRIO%d", cfg.netprio);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	tpl_printf(vars, TPLADD, "PIDFILE", "%s", xml_encode(vars, ESTR(cfg.pidfile)));

	if(cfg.usrfile != NULL) { tpl_addVar(vars, TPLADD, "USERFILE", xml_encode(vars, cfg.usrfile)); }
	if(cfg.disableuserfile == 0) { tpl_addVar(vars, TPLADD, "DISABLEUSERFILECHECKED", "checked"); }
	if(cfg.usrfileflag == 1) { tpl_addVar(vars, TPLADD, "USERFILEFLAGCHECKED", "selected"); }
	if(cfg.mailfile != NULL) { tpl_addVar(vars, TPLADD, "MAILFILE", xml_encode(vars, cfg.mailfile)); }
	if(cfg.disablemail == 0) { tpl_addVar(vars, TPLADD, "DISABLEMAILCHECKED", "checked"); }

	char *value = mk_t_logfile();
	tpl_addVar(vars, TPLADD, "LOGFILE", xml_encode(vars, value));
	free_mk_t(value);
	if(cfg.disablelog == 0) { tpl_addVar(vars, TPLADD, "DISABLELOGCHECKED", "checked"); }
	tpl_printf(vars, TPLADD, "MAXLOGSIZE", "%d", cfg.max_log_size);

	tpl_addVar(vars, TPLADD, "LOGDUPSCHECKED", (cfg.logduplicatelines == 1) ? "checked" : "");
	tpl_printf(vars, TPLADD, "INITIALDEBUGLEVEL", "%u", cfg.initial_debuglevel);

	if(cfg.cwlogdir != NULL) { tpl_addVar(vars, TPLADD, "CWLOGDIR", xml_encode(vars, cfg.cwlogdir)); }
	if(cfg.emmlogdir != NULL) { tpl_addVar(vars, TPLADD, "EMMLOGDIR", xml_encode(vars, cfg.emmlogdir)); }
	tpl_addVar(vars, TPLADD, "ECMFMT", xml_encode(vars, cfg.ecmfmt));
	tpl_printf(vars, TPLADD, "LOGHISTORYLINES", "%u", cfg.loghistorylines);
	if(cfg.sysloghost != NULL) { tpl_addVar(vars, TPLADD, "SYSLOGHOST", xml_encode(vars, cfg.sysloghost)); }
	tpl_printf(vars, TPLADD, "SYSLOGPORT", "%u", cfg.syslogport);


	tpl_printf(vars, TPLADD, "CLIENTTIMEOUT", "%u", cfg.ctimeout);
	tpl_printf(vars, TPLADD, "FALLBACKTIMEOUT", "%u", cfg.ftimeout);
	tpl_printf(vars, TPLADD, "CLIENTMAXIDLE", "%u", cfg.cmaxidle);

	value = mk_t_caidvaluetab(&cfg.ftimeouttab);
	tpl_addVar(vars, TPLADD, "FALLBACKTIMEOUT_PERCAID", value);
	free_mk_t(value);

	tpl_printf(vars, TPLADD, "SLEEP", "%d", cfg.tosleep);
	tpl_addVar(vars, TPLADD, "UNLOCKPARENTALCHECKED", (cfg.ulparent == 1) ? "checked" : "");

	if(cfg.reload_useraccounts) { tpl_addVar(vars, TPLADD, "RELOADUSERACCOUNTSCHECKED", "checked"); }
	if(cfg.reload_readers)      { tpl_addVar(vars, TPLADD, "RELOADREADERSCHECKED", "checked"); }
	if(cfg.reload_provid)       { tpl_addVar(vars, TPLADD, "RELOADPROVIDCHECKED", "checked"); }
	if(cfg.reload_services_ids) { tpl_addVar(vars, TPLADD, "RELOADSERVICESIDSCHECKED", "checked"); }
	if(cfg.reload_tier_ids)     { tpl_addVar(vars, TPLADD, "RELOADTIERUDSCHECKED", "checked"); }
	if(cfg.reload_fakecws)      { tpl_addVar(vars, TPLADD, "RELOADFAKECWSCHECKED", "checked"); }
	if(cfg.reload_ac_stat)      { tpl_addVar(vars, TPLADD, "RELOADACSTATCHECKED", "checked"); }
	if(cfg.reload_log)          { tpl_addVar(vars, TPLADD, "RELOADLOGCHECKED", "checked"); }

	if(cfg.block_same_ip)   { tpl_addVar(vars, TPLADD, "BLOCKSAMEIPCHECKED", "checked"); }
	if(cfg.block_same_name) { tpl_addVar(vars, TPLADD, "BLOCKSAMENAMECHECKED", "checked"); }

	if(cfg.waitforcards == 1)  { tpl_addVar(vars, TPLADD, "WAITFORCARDSCHECKED", "checked"); }
	tpl_printf(vars, TPLADD, "EXTRADELAY", "%d", cfg.waitforcards_extra_delay);
	if(cfg.preferlocalcards == 1)
	{
		tpl_addVar(vars, TPLADD, "PREFERCACHEEX", "selected");
	}
	else if(cfg.preferlocalcards == 2)
	{
		tpl_addVar(vars, TPLADD, "PREFERLOCALCARDS", "selected");
	}

	if(cfg.c35_suppresscmd08)
		{ tpl_addVar(vars, TPLADD, "SUPPRESSCMD08", "checked"); }

	if(cfg.getblockemmauprovid > 0)
	{
		tpl_addVar(vars, TPLADD, "GETBLOCKEMMAUPROVID", "checked");
	}

	if(cfg.reader_restart_seconds)
		{ tpl_printf(vars, TPLADD, "READERRESTARTSECONDS", "%d", cfg.reader_restart_seconds); }

	tpl_addVar(vars, TPLADD, "DROPDUPSCHECKED", (cfg.dropdups == 1) ? "checked" : "");

	tpl_printf(vars, TPLADD, "FAILBANTIME", "%d", cfg.failbantime);
	tpl_printf(vars, TPLADD, "FAILBANCOUNT", "%d", cfg.failbancount);

	tpl_addVar(vars, TPLADD, "DCHECKCSELECTED", (cfg.double_check == 1) ? "checked" : "");

	value = mk_t_ftab(&cfg.double_check_caid);
	tpl_addVar(vars, TPLADD, "DOUBLECHECKCAID", value);
	free_mk_t(value);

	tpl_addVar(vars, TPLADD, "DISABLECRCCWSCHECKEDGLOBAL", (cfg.disablecrccws == 1) ? "checked" : "");

	value = mk_t_ftab(&cfg.disablecrccws_only_for);
	tpl_addVar(vars, TPLADD, "IGNCHKSUMONLYFORGLOBAL", value);
	free_mk_t(value);

#ifdef CS_CACHEEX_AIO
	tpl_addVar(vars, TPLADD, "CACHEEXSRCNAME", (cfg.cacheex_srcname_webif == 1) ? "checked" : "");
#endif

#ifdef LEDSUPPORT
	if(cfg.enableled == 1)
		{ tpl_addVar(vars, TPLADD, "ENABLELEDSELECTED1", "selected"); }
	else if(cfg.enableled == 2)
		{ tpl_addVar(vars, TPLADD, "ENABLELEDSELECTED2", "selected"); }
#endif
	tpl_printf(vars, TPLADD, "TMP", "CCCAMCFGENABLEDSELECTED%d", cfg.cccam_cfg_enabled);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
	tpl_addVar(vars, TPLADD, "CCCAM_CFG_PATH", cfg.cccam_cfg_path);
	tpl_addVar(vars, TPLADD, "CCCAM_CFG_SAVE", (cfg.cccam_cfg_save == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "CCCAM_CFG_REPETITIONS_FORCED", (cfg.cccam_cfg_repetitions_forced == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "CCCAM_CFG_FALLBACKCHECKED", (cfg.cccam_cfg_fallback == 1) ? "checked" : "");

#ifdef MODULE_CCCAM
	if(cfg.cccam_cfg_reconnect_delay)
		{ tpl_printf(vars, TPLADD, "CCCAM_CFG_RECONNECT_DELAY", "%d", cfg.cccam_cfg_reconnect_delay); }

	if(cfg.cccam_cfg_reconnect_attempts)
		{ tpl_printf(vars, TPLADD, "CCCAM_CFG_RECONNECT_ATTEMPTS", "%d", cfg.cccam_cfg_reconnect_attempts); }
#endif
	if(cfg.task_enabled == 1)  { tpl_addVar(vars, TPLADD, "TASKENABLEDCHECKED", "checked"); }

	return tpl_getTpl(vars, "CONFIGGLOBAL");
}

#ifdef WITH_LB
static char *send_ncam_config_loadbalancer(struct templatevars *vars, struct uriparams *params)
{
	setActiveSubMenu(vars, MNU_CFG_LOADBAL);

	if(cs_strlen(getParam(params, "button")) > 0)
	{
		if(cfg.http_readonly)
		{
			tpl_addMsg(vars, "WebIf is in readonly mode. No changes are possible!");
		}
		else
		{
			if(strcmp(getParam(params, "button"), "Load Stats") == 0)
			{
				clear_all_stat();
				load_stat_from_file();
				tpl_addMsg(vars, "Stats loaded from file");
			}

			if(strcmp(getParam(params, "button"), "Save Stats") == 0)
			{
				save_stat_to_file(1);
				tpl_addMsg(vars, "Stats saved to file");
			}

			if(strcmp(getParam(params, "button"), "Clear Stats") == 0)
			{
				clear_all_stat();
				tpl_addMsg(vars, "Stats cleared completly");
			}

			if(strcmp(getParam(params, "button"), "Clear Timeouts") == 0)
			{
				clean_all_stats_by_rc(E_TIMEOUT, 0);
				tpl_addMsg(vars, "Timeout cleared from Stats");
			}

			if(strcmp(getParam(params, "button"), "Clear Not Found") == 0)
			{
				clean_all_stats_by_rc(E_NOTFOUND, 0);
				tpl_addMsg(vars, "Not Found cleared from Stats");
			}

			if(strcmp(getParam(params, "button"), "Clear Invalid") == 0)
			{
				clean_all_stats_by_rc(E_INVALID, 0);
				tpl_addMsg(vars, "Invalid cleared from Stats");
			}
		}
	}

	webif_save_config("global", vars, params);

	tpl_printf(vars, TPLADD, "TMP", "LBMODE%d", cfg.lb_mode);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	tpl_printf(vars, TPLADD, "LBSAVE", "%d", cfg.lb_save);
	if(cfg.lb_savepath) { tpl_addVar(vars, TPLADD, "LBSAVEPATH", xml_encode(vars, cfg.lb_savepath)); }

	tpl_printf(vars, TPLADD, "LBNBESTREADERS", "%d", cfg.lb_nbest_readers);
	char *value = mk_t_caidvaluetab(&cfg.lb_nbest_readers_tab);
	tpl_addVar(vars, TPLADD, "LBNBESTPERCAID", value);
	free_mk_t(value);
	tpl_printf(vars, TPLADD, "LBNFBREADERS", "%d", cfg.lb_nfb_readers);
	tpl_printf(vars, TPLADD, "LBMAXREADERS", "%d", cfg.lb_max_readers);
	tpl_printf(vars, TPLADD, "LBMINECMCOUNT", "%d", cfg.lb_min_ecmcount);
	tpl_printf(vars, TPLADD, "LBMAXECEMCOUNT", "%d", cfg.lb_max_ecmcount);
	tpl_printf(vars, TPLADD, "LBRETRYLIMIT", "%d", cfg.lb_retrylimit);

	value = mk_t_caidvaluetab(&cfg.lb_retrylimittab);
	tpl_addVar(vars, TPLADD, "LBRETRYLIMITS", value);
	free_mk_t(value);

	tpl_printf(vars, TPLADD, "LBREOPENSECONDS", "%d", cfg.lb_reopen_seconds);
	tpl_printf(vars, TPLADD, "LBCLEANUP", "%d", cfg.lb_stat_cleanup);

	tpl_addVar(vars, TPLADD, "LBREOPENINVALID", (cfg.lb_reopen_invalid == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "LBFORCEALWAYS", (cfg.lb_force_reopen_always == 1) ? "checked" : "");

	value = mk_t_caidtab(&cfg.lb_noproviderforcaid);
	tpl_addVar(vars, TPLADD, "LBNOPROVIDERFORCAID", value);
	free_mk_t(value);

	tpl_addVar(vars, TPLADD, "LBAUTOBETATUNNEL", (cfg.lb_auto_betatunnel == 1) ? "checked" : "");

	if(cfg.lb_auto_betatunnel_mode)
	{
		tpl_printf(vars, TPLADD, "TMP", "LBAUTOBETATUNNELMODE%d", cfg.lb_auto_betatunnel_mode);
		tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
	}

	tpl_printf(vars, TPLADD, "LBPREFERBETA", "%d", cfg.lb_auto_betatunnel_prefer_beta);

	tpl_addVar(vars, TPLADD, "LBAUTOTIMEOUT", (cfg.lb_auto_timeout == 1) ? "checked" : "");

	tpl_printf(vars, TPLADD, "LBAUTOTIMEOUTP", "%d", cfg.lb_auto_timeout_p);
	tpl_printf(vars, TPLADD, "LBAUTOTIMEOUTT", "%d", cfg.lb_auto_timeout_t);

	tpl_addVar(vars, TPLADDONCE, "CONFIG_CONTROL", tpl_getTpl(vars, "CONFIGLOADBALANCERCTRL"));

	return tpl_getTpl(vars, "CONFIGLOADBALANCER");
}
#endif

#ifdef MODULE_CAMD33
static char *send_ncam_config_camd33(struct templatevars *vars, struct uriparams *params)
{
	int32_t i;

	setActiveSubMenu(vars, MNU_CFG_CAMD33);

	webif_save_config("camd33", vars, params);

	if(cfg.c33_port)
	{
		tpl_printf(vars, TPLADD, "PORT", "%d", cfg.c33_port);
		if(IP_ISSET(cfg.c33_srvip))    { tpl_addVar(vars, TPLADD, "SERVERIP", cs_inet_ntoa(cfg.c33_srvip)); }
		tpl_addVar(vars, TPLADD, "PASSIVECHECKED", (cfg.c33_passive == 1) ? "checked" : "");

		for(i = 0; i < (int) sizeof(cfg.c33_key); ++i) { tpl_printf(vars, TPLAPPEND, "KEY", "%02X", cfg.c33_key[i]); }
		char *value = mk_t_iprange(cfg.c33_plain);
		tpl_addVar(vars, TPLADD, "NOCRYPT", value);
		free_mk_t(value);
	}

	return tpl_getTpl(vars, "CONFIGCAMD33");
}
#endif

#ifdef MODULE_CAMD35
static char *send_ncam_config_camd35(struct templatevars *vars, struct uriparams *params)
{
	setActiveSubMenu(vars, MNU_CFG_CAMD35);

	webif_save_config("cs357x", vars, params);

	if(cfg.c35_port)
	{
		tpl_printf(vars, TPLADD, "PORT", "%d", cfg.c35_port);
		if(IP_ISSET(cfg.c35_srvip))
			{ tpl_addVar(vars, TPLAPPEND, "SERVERIP", cs_inet_ntoa(cfg.c35_srvip)); }

		if(cfg.c35_udp_suppresscmd08)
			{ tpl_addVar(vars, TPLADD, "SUPPRESSCMD08UDP", "checked"); }

	}
	return tpl_getTpl(vars, "CONFIGCAMD35");
}
#endif

#ifdef MODULE_CAMD35_TCP
static char *send_ncam_config_camd35tcp(struct templatevars *vars, struct uriparams *params)
{
	setActiveSubMenu(vars, MNU_CFG_CAMD35TCP);

	webif_save_config("cs378x", vars, params);

	if((cfg.c35_tcp_ptab.nports > 0) && (cfg.c35_tcp_ptab.ports[0].s_port > 0))
	{

		char *value = mk_t_camd35tcp_port();
		tpl_addVar(vars, TPLADD, "PORT", value);
		free_mk_t(value);

		if(IP_ISSET(cfg.c35_tcp_srvip))
			{ tpl_addVar(vars, TPLAPPEND, "SERVERIP", cs_inet_ntoa(cfg.c35_tcp_srvip)); }

		if(cfg.c35_tcp_suppresscmd08)
			{ tpl_addVar(vars, TPLADD, "SUPPRESSCMD08TCP", "checked"); }
	}
	return tpl_getTpl(vars, "CONFIGCAMD35TCP");
}
#endif

static char *send_ncam_config_cache(struct templatevars *vars, struct uriparams *params)
{
	setActiveSubMenu(vars, MNU_CFG_CACHE);
	tpl_add_group_limit_vars(vars);

	webif_save_config("cache", vars, params);

	tpl_printf(vars, TPLADD, "CACHEDELAY", "%u", cfg.delay);

	tpl_printf(vars, TPLADD, "MAXCACHETIME", "%d", cfg.max_cache_time);

#ifdef CS_CACHEEX
	char *value = NULL;
#ifdef CS_CACHEEX_AIO
	value = mk_t_cacheex_cwcheck_valuetab(&cfg.cw_cache_settings);
	tpl_addVar(vars, TPLADD, "CWCACHESETTINGS", value);
	free_mk_t(value);

	tpl_printf(vars, TPLADD, "CWCACHESIZE", "%u", cfg.cw_cache_size);

	tpl_printf(vars, TPLADD, "CWCACHEMEMORY", "%u", cfg.cw_cache_memory);

	tpl_printf(vars, TPLADD, "ECMCACHESIZE", "%u", cfg.ecm_cache_size);

	tpl_printf(vars, TPLADD, "ECMCACHEMEMORY", "%u", cfg.ecm_cache_memory);

	tpl_printf(vars, TPLADD, "ECMDROPTIME", "%u", cfg.ecm_cache_droptime);
#endif
	value = mk_t_cacheex_valuetab(&cfg.cacheex_wait_timetab);
	tpl_addVar(vars, TPLADD, "WAIT_TIME", value);
	free_mk_t(value);
#ifdef CS_CACHEEX_AIO
	tpl_printf(vars, TPLADD, "WAITTIME_BLOCK_START", "%d", cfg.waittime_block_start);

	tpl_printf(vars, TPLADD, "WAITTIME_BLOCK_TIME", "%d", cfg.waittime_block_time);
#endif
	value = mk_t_caidvaluetab(&cfg.cacheex_mode1_delay_tab);
	tpl_addVar(vars, TPLADD, "CACHEEXMODE1DELAY", value);
	free_mk_t(value);
#ifdef CS_CACHEEX_AIO
	cacheex_filter_rdlock();
	value = mk_t_caidvaluetab(&cfg.cacheex_nopushafter_tab);
	cacheex_filter_unlock();
	tpl_addVar(vars, TPLADD, "CACHEEXNOPUSHAFTER", value);
	free_mk_t(value);
#endif
	tpl_printf(vars, TPLADD, "MAX_HIT_TIME", "%d", cfg.max_hitcache_time);

	tpl_addVar(vars, TPLADD, "CACHEEXSTATSSELECTED", (cfg.cacheex_enable_stats == 1) ? "checked" : "");

	tpl_addVar(vars, TPLADD, "WTTCHECKED", (cfg.wait_until_ctimeout == 1) ? "checked" : "");
#ifdef CS_CACHEEX_AIO
	tpl_addVar(vars, TPLADD, "CACHEEXDROPDIFFS", (cfg.cacheex_dropdiffs == 1) ? "checked" : "");

	value = mk_t_group(cfg.cacheex_push_lg_groups);
	tpl_addVar(vars, TPLADD, "CACHEEXPUSHLGGRPS", value);
	free_mk_t(value);

	tpl_addVar(vars, TPLADD, "LGONLYREMOTESETTINGSCHECKED", (cfg.cacheex_lg_only_remote_settings == 1) ? "checked" : "");

	tpl_addVar(vars, TPLADD, "LOCALGENERATEDONLYCHECKED", (cfg.cacheex_localgenerated_only == 1) ? "checked" : "");

	cacheex_filter_rdlock();
	value = mk_t_ftab(&cfg.cacheex_lg_only_tab);
	cacheex_filter_unlock();
	tpl_addVar(vars, TPLADD, "LGONLYTAB", value);
	free_mk_t(value);

	tpl_addVar(vars, TPLADD, "LOCALGENERATEDONLYINCHECKED", (cfg.cacheex_localgenerated_only_in == 1) ? "checked" : "");

	tpl_addVar(vars, TPLADD, "LGONLYINAIOONLYCHECKED", (cfg.cacheex_lg_only_in_aio_only == 1) ? "checked" : "");

	cacheex_filter_rdlock();
	value = mk_t_ftab(&cfg.cacheex_lg_only_in_tab);
	cacheex_filter_unlock();
	tpl_addVar(vars, TPLADD, "LGONLYINTAB", value);
	free_mk_t(value);

	cacheex_filter_rdlock();
	value = mk_t_cacheex_hitvaluetab(&cfg.cacheex_filter_caidtab);
	cacheex_filter_unlock();
	tpl_addVar(vars, TPLADD, "CACHEEXECMFILTER", value);
	free_mk_t(value);

	cacheex_filter_rdlock();
	value = mk_t_cacheex_hitvaluetab(&cfg.cacheex_filter_caidtab_aio);
	cacheex_filter_unlock();
	tpl_addVar(vars, TPLADD, "CACHEEXECMFILTERAIO", value);
	free_mk_t(value);
#endif
	if(cfg.csp_port)
		{ tpl_printf(vars, TPLADD, "PORT", "%d", cfg.csp_port); }

	if(IP_ISSET(cfg.csp_srvip))
		{ tpl_addVar(vars, TPLAPPEND, "SERVERIP", cs_inet_ntoa(cfg.csp_srvip)); }

	cacheex_filter_rdlock();
	value = mk_t_cacheex_hitvaluetab(&cfg.csp.filter_caidtab);
	cacheex_filter_unlock();
	tpl_addVar(vars, TPLADD, "CSP_ECM_FILTER", value);
	free_mk_t(value);

	value = mk_t_cacheex_cwcheck_valuetab(&cfg.cacheex_cwcheck_tab);
	tpl_addVar(vars, TPLADD, "CACHEEXCWCHECK", value);
	free_mk_t(value);

	tpl_addVar(vars, TPLADD, "ARCHECKED", (cfg.csp.allow_request == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "ARFCHECKED", (cfg.csp.allow_reforward == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "BLOCKFAKECWSCHECKED", (cfg.csp.block_fakecws == 1) ? "checked" : "");
#endif

#ifdef CW_CYCLE_CHECK
#ifndef CS_CACHEEX
	char *value = NULL;
#endif

	tpl_addVar(vars, TPLADD, "CWCYCLECHECK", (cfg.cwcycle_check_enable == 1) ? "checked" : "");

	value = mk_t_caidtab(&cfg.cwcycle_check_caidtab);
	tpl_addVar(vars, TPLADD, "CWCYCLECHECKCAID", value);
	free_mk_t(value);

	tpl_printf(vars, TPLADD, "MAXCYCLELIST", "%d", cfg.maxcyclelist);
	tpl_printf(vars, TPLADD, "KEEPCYCLETIME", "%d", cfg.keepcycletime);

	if(cfg.onbadcycle)
	{
		tpl_printf(vars, TPLADD, "TMP", "ONBADCYCLE%d", cfg.onbadcycle);
		tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
	}

	tpl_addVar(vars, TPLADD, "DROPOLD", (cfg.cwcycle_dropold == 1) ? "checked" : "");

	if(cfg.cwcycle_sensitive)
	{
		tpl_printf(vars, TPLADD, "TMP", "CWCSEN%d", cfg.cwcycle_sensitive);
		tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
	}

	tpl_addVar(vars, TPLADD, "ALLOWBADFROMFFB", (cfg.cwcycle_allowbadfromffb == 1) ? "checked" : "");

	tpl_addVar(vars, TPLADD, "USECWCFROMCE", (cfg.cwcycle_usecwcfromce == 1) ? "checked" : "");


#endif
	return tpl_getTpl(vars, "CONFIGCACHE");
}

#ifdef MODULE_NEWCAMD
static char *send_ncam_config_newcamd(struct templatevars *vars, struct uriparams *params)
{
	int32_t i;

	setActiveSubMenu(vars, MNU_CFG_NEWCAMD);

	webif_save_config("newcamd", vars, params);

	if((cfg.ncd_ptab.nports > 0) && (cfg.ncd_ptab.ports[0].s_port > 0))
	{

		char *value = mk_t_newcamd_port();
		tpl_addVar(vars, TPLADD, "PORT", value);
		free_mk_t(value);

		if(IP_ISSET(cfg.ncd_srvip))
			{ tpl_addVar(vars, TPLADD, "SERVERIP", cs_inet_ntoa(cfg.ncd_srvip)); }

		for(i = 0; i < (int32_t)sizeof(cfg.ncd_key); i++)
			{ tpl_printf(vars, TPLAPPEND, "KEY", "%02X", cfg.ncd_key[i]); }

		value = mk_t_iprange(cfg.ncd_allowed);
		tpl_addVar(vars, TPLADD, "ALLOWED", value);
		free_mk_t(value);

		if(cfg.ncd_keepalive)
			{ tpl_addVar(vars, TPLADD, "KEEPALIVE", "checked"); }
		if(cfg.ncd_mgclient)
			{ tpl_addVar(vars, TPLADD, "MGCLIENTCHK", "checked"); }
	}
	return tpl_getTpl(vars, "CONFIGNEWCAMD");
}
#endif

#ifdef MODULE_GBOX
static char *send_ncam_config_gbox(struct templatevars *vars, struct uriparams *params)
{
	uint8_t 	i=0;
	char		local_gbox_save_gsms[2],local_gbox_msg_type[3], local_gbox_dest_peers[GBOX_MAX_DEST_PEERS*5], tmp_gbox_dest_peers[GBOX_MAX_DEST_PEERS*5] ;
	int			n=0;
	char		*ptr1, *saveptr1, *isbroadcast = NULL;
	const char	*s;
	uint16_t	gbox_dest_peers_tmp;

	setActiveSubMenu(vars, MNU_CFG_GBOX);
	webif_save_config("gbox", vars, params);
	/*
	 * Action when GetOnlinePeers is pressed
	 */
	if(streq(getParam(params, "action"), "Online peers"))
	{
		if(!webif_deny_readonly(vars))
		{
			gbox_get_online_peers();
			// retrieve value from Webif
			cs_strncpy(local_gbox_save_gsms, getParam(params, "gbox_save_gsms"), sizeof(local_gbox_save_gsms));
			cfg.gbox_save_gsms=atoi(local_gbox_save_gsms);
			cs_strncpy(local_gbox_msg_type, getParam(params, "gbox_msg_type"), sizeof(local_gbox_msg_type));
			cfg.gbox_msg_type=atoi(local_gbox_msg_type);
			cs_strncpy(cfg.gbox_msg_txt,getParam(params, "gbox_msg_txt"), sizeof(cfg.gbox_msg_txt));
		}
	}
	/*
	 *  Action when ResetGSMS button is pressed
	 */
	if(streq(getParam(params, "action"), "resetallgsms"))
	{
		if(!webif_deny_readonly(vars))
		{
			cfg.gbox_save_gsms = 0;
			cfg.gbox_msg_type = 0;
			for(i = 0; i < GBOX_MAX_DEST_PEERS; i++)
			{
				cfg.gbox_dest_peers[i]='\0';
			}
			cfg.gbox_dest_peers_num=0;
			for(i = 0; i < GBOX_MAX_MSG_TXT; i++)
			{
				cfg.gbox_msg_txt[i]='\0';
			}
			tpl_addMsg(vars, "GBOX: Reset GSMS datas done!");
		}
	}
	/*
	 * Action when Send GSMS is pressed
	 */
	if(streq(getParam(params, "action"), "Send GSMS"))
	{
		if(!webif_deny_readonly(vars))
		{
			// retrieve value from Webif
			cs_strncpy(local_gbox_msg_type, getParam(params, "gbox_msg_type"), sizeof(local_gbox_msg_type));
			cfg.gbox_msg_type=atoi(local_gbox_msg_type);
			cs_strncpy(local_gbox_dest_peers, strtoupper(trim(getParam(params, "gbox_dest_peers"))), sizeof(local_gbox_dest_peers));
			cs_strncpy(tmp_gbox_dest_peers, local_gbox_dest_peers, sizeof(tmp_gbox_dest_peers));
			cs_strncpy(cfg.gbox_msg_txt,getParam(params, "gbox_msg_txt"), sizeof(cfg.gbox_msg_txt));
			n=0;
			for (ptr1 = strtok_r(tmp_gbox_dest_peers, ",", &saveptr1); (ptr1); ptr1 = strtok_r(NULL, ",", &saveptr1))
			{
				ptr1 = trim(ptr1);
				s = ptr1;
				if((n < GBOX_MAX_DEST_PEERS) && s[0] != '\0' && (s[strspn(s, "0123456789abcdefABCDEF")] == 0))
				{ cfg.gbox_dest_peers[n++] = a2i(ptr1, cs_strlen(ptr1)); }
			}
			cfg.gbox_dest_peers_num = n;
			/*
				Start sending GBox SMS
			*/
			if((cs_strlen(cfg.gbox_msg_txt) > 5))
			{
				isbroadcast=strstr(local_gbox_dest_peers, "FFFF");
				if(isbroadcast == NULL)
				{
					n =0;
					for(i = 0, ptr1 = strtok_r(local_gbox_dest_peers, ",", &saveptr1); (i < 4) && (ptr1); i++, ptr1 = strtok_r(NULL, ",", &saveptr1))
					{
						ptr1 = trim(ptr1);
						s=ptr1;
						if((n < GBOX_MAX_DEST_PEERS) && s[0] != '\0' && (s[strspn(s, "0123456789abcdefABCDEF")] == 0))
						{
							gbox_dest_peers_tmp = a2i(ptr1, cs_strlen(ptr1));
							if(gbox_direct_send_gsms(gbox_dest_peers_tmp, cfg.gbox_msg_type, cfg.gbox_msg_txt)) { cs_log("GBOX  message sent to[%04X] type[%d] text[%s] ", gbox_dest_peers_tmp, cfg.gbox_msg_type, cfg.gbox_msg_txt);}
							n++;
						}
					}
					tpl_addMsg(vars, "GBOX Send SMS: individual messages started.");
				}
				else
				{
					if(gbox_direct_send_gsms(0xFFFF, cfg.gbox_msg_type, cfg.gbox_msg_txt)) { cs_log("GBOX broadcast message sent type[%d] text[%s] ", cfg.gbox_msg_type, cfg.gbox_msg_txt);}
					tpl_addMsg(vars, "GBOX Send SMS: broadcast started.");
				}
			}
			else
			{
				cs_log("GBox SMS: destination peers or message text not specified or too short");
				tpl_addMsg(vars, "GBOX: Send SMS failed - error in input fields: dest peers or text message.");
			}
		}
	}

	tpl_addVar(vars, TPLADD, "HOSTNAME", xml_encode(vars, cfg.gbox_hostname));
	char *value0 = mk_t_gbox_port();
	tpl_addVar(vars, TPLAPPEND, "PORT", value0);
	free_mk_t(value0);
	tpl_printf(vars, TPLADD, "MYGBOXPASSWORD", "%08X", cfg.gbox_password);
	tpl_printf(vars, TPLADD, "MYGBOXID", "%04X", gbox_get_local_gbox_id());
	tpl_printf(vars, TPLADD, "GBOXRECONNECT", "%d", cfg.gbox_reconnect);
	tpl_printf(vars, TPLADD, "GBOXMYVERS", "%02X", cfg.gbox_my_vers);
	tpl_printf(vars, TPLAPPEND, "GBOXMYCPUAPI", "%02X", cfg.gbox_my_cpu_api);
#ifdef MODULE_CCCAM
	if(cfg.cc_gbx_reshare_en == 1)  { tpl_addVar(vars, TPLADD, "GBOXCCCRESHARE", "checked"); }
	tpl_addVar(vars, TPLAPPEND, "CCCDEPENDINGCONFIG", tpl_getTpl(vars, "CCCAMRESHAREBIT"));
#endif
	if(cfg.log_hello == 1)  { tpl_addVar(vars, TPLADD, "GBOXLOGHELLO", "checked"); }
	if(cfg.gsms_dis == 1)  { tpl_addVar(vars, TPLADD, "GBOXGSMSDISABLE", "checked"); }
	if(cfg.dis_attack_txt == 1)  { tpl_addVar(vars, TPLADD, "GBOXDISATTACKTXT", "checked"); }
	if(cfg.gbox_tmp_dir != NULL) { tpl_addVar(vars, TPLADD, "GBOXTMPDIR", xml_encode(vars, cfg.gbox_tmp_dir)); }
	char *value1 = mk_t_gbox_proxy_card();
	tpl_addVar(vars, TPLAPPEND, "GBOXPROXYCARD", value1);
	free_mk_t(value1);
	char *value2 = mk_t_gbox_ignored_peer();
	tpl_addVar(vars, TPLAPPEND, "GBOXIGNOREDPEER", value2);
	free_mk_t(value2);
	char *value3 = mk_t_gbox_block_ecm();
	tpl_addVar(vars, TPLAPPEND, "GBOXBLOCKECM", value3);
	free_mk_t(value3);
	char *value4 = mk_t_accept_remm_peer();
	tpl_addVar(vars, TPLAPPEND, "GBOXACCEPTREMM", value4);
	free_mk_t(value4);
/*
 *	GBOX SMS
*/
	tpl_addVar(vars, TPLADD, "GBOXSAVEGSMS", (cfg.gbox_save_gsms == 1) ? "checked" : "");
	if(cfg.gbox_msg_type == 0)
	{
		tpl_addVar(vars, TPLADD, "GBOXMSGTYPENORMAL", "selected");
	}
	else if(cfg.gbox_msg_type == 1)
	{
		tpl_addVar(vars, TPLADD, "GBOXMSGTYPEOSD", "selected");
	}
	char *gmsg_dest_peers = mk_t_gbox_dest_peers();
	tpl_addVar(vars, TPLADD, "GBOXMSGDESTPEERS", gmsg_dest_peers);
	free_mk_t(gmsg_dest_peers);
	tpl_addVar(vars, TPLADD, "GBOXMSGTXT", xml_encode(vars, cfg.gbox_msg_txt));

	return tpl_getTpl(vars, "CONFIGGBOX");
}
#endif

#ifdef MODULE_RADEGAST
static char *send_ncam_config_radegast(struct templatevars *vars, struct uriparams *params)
{
	setActiveSubMenu(vars, MNU_CFG_RADEGAST);

	webif_save_config("radegast", vars, params);

	tpl_printf(vars, TPLADD, "PORT", "%d", cfg.rad_port);
	if(IP_ISSET(cfg.rad_srvip))
		{ tpl_addVar(vars, TPLADD, "SERVERIP", cs_inet_ntoa(cfg.rad_srvip)); }
	tpl_addVar(vars, TPLADD, "USERNAME", xml_encode(vars, cfg.rad_usr));

	char *value = mk_t_iprange(cfg.rad_allowed);
	tpl_addVar(vars, TPLADD, "ALLOWED", value);
	free_mk_t(value);

	return tpl_getTpl(vars, "CONFIGRADEGAST");
}
#endif

#ifdef MODULE_SCAM
static char *send_ncam_config_scam(struct templatevars *vars, struct uriparams *params)
{
	setActiveSubMenu(vars, MNU_CFG_SCAM);

	webif_save_config("scam", vars, params);

	tpl_printf(vars, TPLADD, "PORT", "%d", cfg.scam_port);
	if(IP_ISSET(cfg.scam_srvip))
		{ tpl_addVar(vars, TPLADD, "SERVERIP", cs_inet_ntoa(cfg.scam_srvip)); }

	char *value = mk_t_iprange(cfg.scam_allowed);
	tpl_addVar(vars, TPLADD, "ALLOWED", value);
	free_mk_t(value);

	return tpl_getTpl(vars, "CONFIGSCAM");
}
#endif

#ifdef MODULE_STREAMRELAY
static char *send_ncam_config_streamrelay(struct templatevars *vars, struct uriparams *params)
{
	char *value;

	setActiveSubMenu(vars, MNU_CFG_STREAMRELAY);

	webif_save_config("streamrelay", vars, params);

	tpl_printf(vars, TPLADD, "TMP", "STREAMRELAYENABLEDSELECTED%d", cfg.stream_relay_enabled);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
	tpl_printf(vars, TPLADD, "STREAM_RELAY_PORT", "%d", cfg.stream_relay_port);
	if(cfg.stream_relay_user)
		{ tpl_printf(vars, TPLADD, "STREAM_RELAY_USER", "%s", xml_encode(vars, cfg.stream_relay_user)); }
	value = mk_t_caidtab(&cfg.stream_relay_ctab);
	tpl_addVar(vars, TPLADD, "STREAM_RELAY_CTAB", value);
	free_mk_t(value);

	tpl_printf(vars, TPLADD, "STREAM_SOURCE_HOST", "%s", xml_encode(vars, cfg.stream_source_host));
	tpl_addVar(vars, TPLADD, "STREAM_CLIENT_SOURCE_HOST", (cfg.stream_client_source_host == 1) ? "checked" : "");
	tpl_printf(vars, TPLADD, "STREAM_SOURCE_PORT", "%d", cfg.stream_source_port);
	if(cfg.stream_source_auth_user)
		{ tpl_printf(vars, TPLADD, "STREAM_SOURCE_AUTH_USER", "%s", xml_encode(vars, cfg.stream_source_auth_user)); }
	if(cfg.stream_source_auth_password)
		{ tpl_printf(vars, TPLADD, "STREAM_SOURCE_AUTH_PASSWORD", "%s", xml_encode(vars, cfg.stream_source_auth_password)); }

#ifdef WITH_EMU
	tpl_printf(vars, TPLADD, "TMP", "STREAMEMMENABLEDSELECTED%d", cfg.emu_stream_emm_enabled);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
	tpl_printf(vars, TPLADD, "STREAM_ECM_DELAY", "%d", cfg.emu_stream_ecm_delay);
#endif
	tpl_printf(vars, TPLADD, "STREAM_RELAY_BUFFER_TIME", "%d", cfg.stream_relay_buffer_time);
	tpl_printf(vars, TPLADD, "STREAM_RELAY_RECONNECT_COUNT", "%d", cfg.stream_relay_reconnect_count);

	tpl_printf(vars, TPLADD, "TMP", "STREAMCONFIGCLIENTSELECTED%d", cfg.stream_display_client);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	tpl_addVar(vars, TPLADD, "STREAM_REUSE_CLIENT", (cfg.stream_reuse_client == 1) ? "checked" : "");
#ifdef WEBIF
	tpl_addVar(vars, TPLADD, "STREAM_HIDE_CLIENT", (cfg.stream_hide_client == 1) ? "checked" : "");
#endif

	return tpl_getTpl(vars, "CONFIGSTREAMRELAY");
}
#endif

#ifdef MODULE_CCCAM
static char *send_ncam_config_cccam(struct templatevars *vars, struct uriparams *params)
{

	setActiveSubMenu(vars, MNU_CFG_CCCAM);

#ifdef MODULE_CCCSHARE
	if(strcmp(getParam(params, "button"), "Refresh list") == 0)
	{
		if(!webif_deny_readonly(vars))
		{
			cs_log_dbg(D_TRACE, "Entitlements: Refresh Shares start");
			refresh_shares();
			cs_log_dbg(D_TRACE, "Entitlements: Refresh Shares finished");
			tpl_addMsg(vars, "Refresh Shares started");
		}
	}
#endif

	webif_save_config("cccam", vars, params);

	if(streq(getParam(params, "action"), "execute") && !cfg.http_readonly)
		{ cc_update_nodeid(); }

	tpl_printf(vars, TPLADD, "RECV_TIMEOUT", "%u", cfg.cc_recv_timeout);

	tpl_printf(vars, TPLADD, "NODEID", "%02X%02X%02X%02X%02X%02X%02X%02X",
			cc_node_id[0], cc_node_id[1], cc_node_id[2], cc_node_id[3],
			cc_node_id[4], cc_node_id[5], cc_node_id[6], cc_node_id[7]);

#ifdef MODULE_CCCSHARE
	char *value = mk_t_cccam_port();
	tpl_addVar(vars, TPLAPPEND, "PORT", value);
	free_mk_t(value);

	if(IP_ISSET(cfg.cc_srvip))
		{ tpl_addVar(vars, TPLADD, "SERVERIP", cs_inet_ntoa(cfg.cc_srvip)); }

	tpl_printf(vars, TPLADD, "RESHARE", "%d", cfg.cc_reshare);

	if(!strcmp((char *)cfg.cc_version, "2.0.9"))
	{
		tpl_addVar(vars, TPLADD, "VERSIONSELECTED0", "selected");
	}
	else if(!strcmp((char *)cfg.cc_version, "2.0.11"))
	{
		tpl_addVar(vars, TPLADD, "VERSIONSELECTED1", "selected");
	}
	else if(!strcmp((char *)cfg.cc_version, "2.1.1"))
	{
		tpl_addVar(vars, TPLADD, "VERSIONSELECTED2", "selected");
	}
	else if(!strcmp((char *)cfg.cc_version, "2.1.2"))
	{
		tpl_addVar(vars, TPLADD, "VERSIONSELECTED3", "selected");
	}
	else if(!strcmp((char *)cfg.cc_version, "2.1.3"))
	{
		tpl_addVar(vars, TPLADD, "VERSIONSELECTED4", "selected");
	}
	else if(!strcmp((char *)cfg.cc_version, "2.1.4"))
	{
		tpl_addVar(vars, TPLADD, "VERSIONSELECTED5", "selected");
	}
	else if(!strcmp((char *)cfg.cc_version, "2.2.0"))
	{
		tpl_addVar(vars, TPLADD, "VERSIONSELECTED6", "selected");
	}
	else if(!strcmp((char *)cfg.cc_version, "2.2.1"))
	{
		tpl_addVar(vars, TPLADD, "VERSIONSELECTED7", "selected");
	}
	else if(!strcmp((char *)cfg.cc_version, "2.3.0"))
	{
		tpl_addVar(vars, TPLADD, "VERSIONSELECTED8", "selected");
	}
	else if(!strcmp((char *)cfg.cc_version, "2.3.1"))
	{
		tpl_addVar(vars, TPLADD, "VERSIONSELECTED9", "selected");
	}
	else if(!strcmp((char *)cfg.cc_version, "2.3.2"))
	{
		tpl_addVar(vars, TPLADD, "VERSIONSELECTED10", "selected");
	}

	tpl_printf(vars, TPLADD, "UPDATEINTERVAL", "%d", cfg.cc_update_interval);

	tpl_addVar(vars, TPLADD, "STEALTH", (cfg.cc_stealth == 1) ? "checked" : "");

	tpl_printf(vars, TPLADD, "TMP", "MINIMIZECARDSELECTED%d", cfg.cc_minimize_cards);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	tpl_printf(vars, TPLADD, "TMP", "RESHAREMODE%d", cfg.cc_reshare_services);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	tpl_printf(vars, TPLADD, "TMP", "IGNRSHRSELECTED%d", cfg.cc_ignore_reshare);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	tpl_addVar(vars, TPLADD, "FORWARDORIGINCARD", (cfg.cc_forward_origin_card == 1) ? "checked" : "");

	tpl_addVar(vars, TPLADD, "KEEPCONNECTED", (cfg.cc_keep_connected == 1) ? "checked" : "");

	if (cfg.cc_autosidblock)
		tpl_addVar(vars, TPLADD, "AUTOSIDBLOCK", (cfg.cc_autosidblock == 1) ? "checked" : "");

	tpl_addVar(vars, TPLADDONCE, "CONFIG_CONTROL", tpl_getTpl(vars, "CONFIGCCCAMCTRL"));
#endif

	return tpl_getTpl(vars, "CONFIGCCCAM");
}
#endif

static bool is_ext(const char *path, const char *ext)
{
	size_t lenpath = cs_strlen(path);
	size_t lenext = cs_strlen(ext);
	if(lenext > lenpath)
		{ return 0; }
	return memcmp(path + lenpath - lenext, ext, lenext) == 0;
}

static char *send_ncam_config_webif(struct templatevars *vars, struct uriparams *params)
{
	int32_t i;

	setActiveSubMenu(vars, MNU_CFG_WEBIF);

	webif_save_config("webif", vars, params);

	tpl_printf(vars, TPLADD, "HTTPPORT", "%s%d", cfg.http_use_ssl ? "+" : "", cfg.http_port);
	if(IP_ISSET(cfg.http_srvip))
		{ tpl_addVar(vars, TPLAPPEND, "SERVERIP", cs_inet_ntoa(cfg.http_srvip)); }

	tpl_addVar(vars, TPLADD, "HTTPUSER", xml_encode(vars, cfg.http_user));
	tpl_addVar(vars, TPLADD, "HTTPPASSWORD", xml_encode(vars, cfg.http_pwd));
	tpl_addVar(vars, TPLADD, "HTTPNCAMLABEL", xml_encode(vars, cfg.http_ncam_label));

	// css style selector
	tpl_printf(vars, TPLADD, "CSSOPTIONS", "\t\t\t\t\t\t<option value=\"\"%s>embedded</option>\n",
			   !cfg.http_css ? " selected" : "");

	if(cfg.http_tpl)
	{
		char path[255];
		tpl_getFilePathInSubdir(cfg.http_tpl, "", "style", ".css", path, 255);
		if(file_exists(path))
		{
			const char *enc_path = xml_encode(vars, path);
			tpl_printf(vars, TPLAPPEND, "CSSOPTIONS", "\t\t\t\t\t\t<option value=\"%s\"%s>%s (template)</option>\n",
					   enc_path,
					   cfg.http_css && strstr(cfg.http_css, path) ? " selected" : "",
					   enc_path);
		}
	}

	struct dirent **namelist;
	int count = scandir(cs_confdir, &namelist, 0, NULL);

	if( count >= 0 )
	{
		const char *enc_confdir = xml_encode(vars, cs_confdir);
		for( i = 0 ; i < count; i++ )
		{
			if(is_ext(namelist[i]->d_name, ".css"))
			{
				const char *enc_dname = xml_encode(vars, namelist[i]->d_name);
				tpl_printf(vars, TPLAPPEND, "CSSOPTIONS", "\t\t\t\t\t\t<option value=\"%s%s\"%s>%s%s</option>\n",
						   enc_confdir,
						   enc_dname,
						   cfg.http_css && strstr(cfg.http_css, namelist[i]->d_name) ? " selected" : "",
						   enc_confdir, enc_dname);
			}
			free( namelist[i] );
		}
		free(namelist);
	}

	tpl_addVar(vars, TPLADD, "HTTPBCOLOR", cfg.http_backround_color);
	tpl_addVar(vars, TPLADD, "HTTPTCOLOR", cfg.http_text_color);
	if(cfg.http_style)
	{
		tpl_addVar(vars, TPLADD, "HTTPCOLOR", "checked");
		tpl_addVar(vars, TPLADD, "VIEW_STYLE", tpl_getTpl(vars, "STYLE")); 
	}
	if(cfg.http_prepend_embedded_css)
		{ tpl_addVar(vars, TPLADD, "HTTPPREPENDEMBEDDEDCSS", "checked"); }

	tpl_addVar(vars, TPLADD, "HTTPHELPLANG", xml_encode(vars, cfg.http_help_lang));
	tpl_addVar(vars, TPLADD, "HTTPLOCALE", xml_encode(vars, cfg.http_locale));
	tpl_printf(vars, TPLADD, "HTTPEMMUCLEAN", "%d", cfg.http_emmu_clean);
	tpl_printf(vars, TPLADD, "HTTPEMMSCLEAN", "%d", cfg.http_emms_clean);
	tpl_printf(vars, TPLADD, "HTTPEMMGCLEAN", "%d", cfg.http_emmg_clean);
	tpl_printf(vars, TPLADD, "HTTPREFRESH", "%d", cfg.http_refresh);
	tpl_printf(vars, TPLADD, "HTTPMAXREQUESTSIZE", "%d", cfg.http_max_request_size);
	tpl_printf(vars, TPLADD, "HTTPPOLLREFRESH", "%d", cfg.poll_refresh);
	tpl_addVar(vars, TPLADD, "HTTPTPL", xml_encode(vars, cfg.http_tpl));
	tpl_addVar(vars, TPLADD, "HTTPPICONPATH", xml_encode(vars, cfg.http_piconpath));
	tpl_addVar(vars, TPLADD, "HTTPSCRIPT", xml_encode(vars, cfg.http_script));
	tpl_addVar(vars, TPLADD, "HTTPJSCRIPT", xml_encode(vars, cfg.http_jscript));
#ifndef WEBIF_JQUERY
	tpl_addVar(vars, TPLADD, "HTTPEXTERNJQUERY", xml_encode(vars, cfg.http_extern_jquery));
#endif
	tpl_printf(vars, TPLADD, "HTTPPICONSIZE", "%d", cfg.http_picon_size);

	if(cfg.http_hide_idle_clients > 0) { tpl_addVar(vars, TPLADD, "CHECKED", "checked"); }
	tpl_addVar(vars, TPLADD, "HTTPHIDETYPE", xml_encode(vars, cfg.http_hide_type));
	if(cfg.http_status_log > 0) { tpl_addVar(vars, TPLADD, "SHOWLOGCHECKED", "checked"); }
	if(cfg.http_showpicons > 0) { tpl_addVar(vars, TPLADD, "SHOWPICONSCHECKED", "checked"); }
	if(cfg.http_showmeminfo > 0) { tpl_addVar(vars, TPLADD, "SHOWMEMINFOCHECKED", "checked"); }
	if(cfg.http_showuserinfo > 0) { tpl_addVar(vars, TPLADD, "SHOWUSERINFOCHECKED", "checked"); }
	if(cfg.http_showreaderinfo > 0) { tpl_addVar(vars, TPLADD, "SHOWREADERINFOCHECKED", "checked"); }
	if(cfg.http_showcacheexinfo > 0) { tpl_addVar(vars, TPLADD, "SHOWCACHEEXINFOCHECKED", "checked"); }
	if(cfg.http_showloadinfo > 0) { tpl_addVar(vars, TPLADD, "SHOWLOADINFOCHECKED", "checked"); }
	if(cfg.http_showecminfo > 0) { tpl_addVar(vars, TPLADD, "SHOWECMINFOCHECKED", "checked"); }

	tpl_addVar(vars, TPLADD, "HTTPUTF8", (cfg.http_utf8 == 1) ? "checked" : "");

	char *value = mk_t_iprange(cfg.http_allowed);
	tpl_addVar(vars, TPLADD, "HTTPALLOW", value);
	free_mk_t(value);

	for(i = 0; i < MAX_HTTP_DYNDNS; i++)
	{
		if(cfg.http_dyndns[i][0])
		{
			tpl_addVar(vars, TPLAPPEND, "HTTPDYNDNS", i > 0 ? "," : "");
			tpl_addVar(vars, TPLAPPEND, "HTTPDYNDNS", xml_encode(vars, (char *)cfg.http_dyndns[i]));
		}
	}

	tpl_addVar(vars, TPLADD, "HTTPSAVEFULLSELECT", (cfg.http_full_cfg == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "HTTPOVERWRITEBAKFILE", (cfg.http_overwrite_bak_file == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "HTTPREADONLY", (cfg.http_readonly == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "HTTPHIDEUSERSDISABLED", (cfg.http_hide_users_disabled == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "HTTPHIDEUSERSEXPIRED", (cfg.http_hide_users_expired == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "HTTPBLURUSERSNAME", (cfg.http_blur_users_name == 1) ? "checked" : "");


#ifdef WITH_SSL
	if(cfg.http_cert != NULL) { tpl_addVar(vars, TPLADD, "HTTPCERT", xml_encode(vars, cfg.http_cert)); }
	tpl_addVar(vars, TPLADD, "HTTPFORCESECUREMODESELECT", (cfg.https_force_secure_mode == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "HTTPAUTOCREATECERTSELECT", (cfg.https_auto_create_cert == 1) ? "checked" : "");
#endif

#ifndef WEBIF_JQUERY
	tpl_addVar(vars, TPLADDONCE, "CONFIGWEBIFJQUERY", tpl_getTpl(vars, "CONFIGWEBIFJQUERYBIT"));
#endif

	tpl_printf(vars, TPLADD, "AULOW", "%d", cfg.aulow);
	tpl_printf(vars, TPLADD, "HIDECLIENTTO", "%d", cfg.hideclient_to);

	return tpl_getTpl(vars, "CONFIGWEBIF");
}

#ifdef LCDSUPPORT
static char *send_ncam_config_lcd(struct templatevars *vars, struct uriparams *params)
{
	setActiveSubMenu(vars, MNU_CFG_LCD);

	webif_save_config("lcd", vars, params);

	tpl_addVar(vars, TPLADD, "ENABLELCDSELECTED", (cfg.enablelcd == 1) ? "checked" : "");

	if(cfg.lcd_output_path != NULL)
		{ tpl_addVar(vars, TPLADD, "LCDOUTPUTPATH", cfg.lcd_output_path); }

	tpl_addVar(vars, TPLADD, "LCDHIDEIDLE", (cfg.lcd_hide_idle == 1) ? "checked" : "");

	tpl_printf(vars, TPLADD, "LCDREFRESHINTERVAL", "%d", cfg.lcd_write_intervall);

	return tpl_getTpl(vars, "CONFIGLCD");
}
#endif

#ifdef MODULE_MONITOR
static char *send_ncam_config_monitor(struct templatevars *vars, struct uriparams *params)
{
	setActiveSubMenu(vars, MNU_CFG_MONITOR);

	webif_save_config("monitor", vars, params);

	tpl_printf(vars, TPLADD, "MONPORT", "%d", cfg.mon_port);
	if(IP_ISSET(cfg.mon_srvip))
		{ tpl_addVar(vars, TPLADD, "SERVERIP", cs_inet_ntoa(cfg.mon_srvip)); }

	tpl_printf(vars, TPLADD, "AULOW", "%d", cfg.aulow);
	tpl_printf(vars, TPLADD, "HIDECLIENTTO", "%d", cfg.hideclient_to);

	char *value = mk_t_iprange(cfg.mon_allowed);
	tpl_addVar(vars, TPLADD, "NOCRYPT", value);
	free_mk_t(value);

	//Monlevel selector
	tpl_printf(vars, TPLADD, "TMP", "MONSELECTED%d", cfg.mon_level);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	return tpl_getTpl(vars, "CONFIGMONITOR");
}
#endif

#ifdef MODULE_SERIAL
static char *send_ncam_config_serial(struct templatevars *vars, struct uriparams *params)
{
	setActiveSubMenu(vars, MNU_CFG_SERIAL);

	webif_save_config("serial", vars, params);

	if(cfg.ser_device && cfg.ser_device[0])
	{
		char sdevice[cs_strlen(cfg.ser_device) + 1];
		cs_strncpy(sdevice, cfg.ser_device, sizeof(sdevice));
		char *ptr, *saveptr1 = NULL;
		char delimiter[2];
		delimiter[0] = 1;
		delimiter[1] = '\0';
		for(ptr = strtok_r(sdevice, delimiter, &saveptr1); ptr; ptr = strtok_r(NULL, delimiter, &saveptr1))
		{
			tpl_addVar(vars, TPLADD, "SERIALDEVICE", xml_encode(vars, ptr));
			tpl_addVar(vars, TPLAPPEND, "DEVICES", tpl_getTpl(vars, "CONFIGSERIALDEVICEBIT"));
		}
	}

	tpl_addVar(vars, TPLADD, "SERIALDEVICE", "");
	tpl_addVar(vars, TPLAPPEND, "DEVICES", tpl_getTpl(vars, "CONFIGSERIALDEVICEBIT"));

	return tpl_getTpl(vars, "CONFIGSERIAL");
}
#endif

#ifdef HAVE_DVBAPI
extern const char *boxdesc[];

static char *send_ncam_config_dvbapi(struct templatevars *vars, struct uriparams *params)
{
	int32_t i;

	setActiveSubMenu(vars, MNU_CFG_DVBAPI);

	webif_save_config("dvbapi", vars, params);

	if(cfg.dvbapi_enabled > 0)
		{ tpl_addVar(vars, TPLADD, "ENABLEDCHECKED", "checked"); }

	if(cfg.dvbapi_au > 0)
		{ tpl_addVar(vars, TPLADD, "AUCHECKED", "checked"); }

	if(cfg.dvbapi_delayer > 0)
		{ tpl_printf(vars, TPLADD, "DELAYER", "%d", cfg.dvbapi_delayer); }

	tpl_printf(vars, TPLADD, "BOXTYPE", "<option value=\"\"%s>None</option>\n", cfg.dvbapi_boxtype == 0 ? " selected" : "");
	for(i = 1; i <= BOXTYPES; i++)
	{
		tpl_printf(vars, TPLAPPEND, "BOXTYPE", "<option%s>%s</option>\n", cfg.dvbapi_boxtype == i ? " selected" : "", boxdesc[i]);
	}

	tpl_addVar(vars, TPLADD, "USERNAME", xml_encode(vars, cfg.dvbapi_usr));

	//PMT Mode
	tpl_printf(vars, TPLADD, "TMP", "PMTMODESELECTED%d", cfg.dvbapi_pmtmode);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	//Request Mode
	tpl_printf(vars, TPLADD, "TMP", "REQMODESELECTED%d", cfg.dvbapi_requestmode);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	//ecminfo_file
	if(cfg.dvbapi_ecminfo_file > 0)
		{ tpl_addVar(vars, TPLADD, "ECMINFOFILECHECKED", "checked"); }

	//ecminfo_type
	tpl_printf(vars, TPLADD, "TMP", "ECMINFOTYPESELECTED%d", cfg.dvbapi_ecminfo_type);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	//read_sdt
	tpl_printf(vars, TPLADD, "TMP", "READSDTSELECTED%d", cfg.dvbapi_read_sdt);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	//extended_cw_api
	tpl_printf(vars, TPLADD, "TMP", "EXTENDEDCWAPISELECTED%d", cfg.dvbapi_extended_cw_api);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
#if defined(WITH_WI) && !defined(WI_OLD)
	//wi_sosket_id
	tpl_printf(vars, TPLAPPEND, "WISOCKETID", "\t\t<TR><TD>Wi socket id:</TD><TD><input name=\"""wi_sosket_id""\" class=\"""withunit short""\" type=\"""text""\" maxlength=\"""2""\" value=\"""%d""\"></TD></TR>", cfg.dvbapi_wi_sosket_id);
#endif
	//write_sdt_prov
	if(cfg.dvbapi_write_sdt_prov > 0)
		{ tpl_addVar(vars, TPLADD, "WRITESDTPROVCHECKED", "checked"); }

#ifdef MODULE_STREAMRELAY
	//demuxer_fix
	if(cfg.dvbapi_demuxer_fix > 0)
		{ tpl_addVar(vars, TPLADD, "DEMUXERFIXCHECKED", "checked"); }
#endif

	//TCP listen port
	if(cfg.dvbapi_listenport > 0)
		{ tpl_printf(vars, TPLADD, "LISTENPORT", "%d", cfg.dvbapi_listenport); }

	if(IP_ISSET(cfg.dvbapi_srvip))
		{ tpl_addVar(vars, TPLADD, "SERVERIP", cs_inet_ntoa(cfg.dvbapi_srvip)); }

	return tpl_getTpl(vars, "CONFIGDVBAPI");
}
#endif

#ifdef CS_ANTICASC
static char *send_ncam_config_anticasc(struct templatevars *vars, struct uriparams *params)
{
	setActiveSubMenu(vars, MNU_CFG_ANTICASC);

	webif_save_config("anticasc", vars, params);

	if(cfg.ac_enabled > 0) { tpl_addVar(vars, TPLADD, "CHECKED", "checked"); }
	tpl_printf(vars, TPLADD, "NUMUSERS", "%d", cfg.ac_users);
	tpl_printf(vars, TPLADD, "SAMPLETIME", "%d", cfg.ac_stime);
	tpl_printf(vars, TPLADD, "SAMPLES", "%d", cfg.ac_samples);

	tpl_printf(vars, TPLADD, "TMP", "PENALTY%d", cfg.ac_penalty);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	if(cfg.ac_logfile)
		{ tpl_addVar(vars, TPLADD, "ACLOGFILE", xml_encode(vars, cfg.ac_logfile)); }
	tpl_printf(vars, TPLADD, "FAKEDELAY", "%d", cfg.ac_fakedelay);
	tpl_printf(vars, TPLADD, "DENYSAMPLES", "%d", cfg.ac_denysamples);

	if(cfg.acosc_enabled == 1)
		{ tpl_addVar(vars, TPLADD, "ACOSC_CHECKED", "checked"); }
	tpl_printf(vars, TPLADD, "ACOSC_MAX_ECMS_PER_MINUTE", "%d", cfg.acosc_max_ecms_per_minute);
	tpl_printf(vars, TPLADD, "ACOSC_MAX_ACTIVE_SIDS", "%d", cfg.acosc_max_active_sids);
	tpl_printf(vars, TPLADD, "ACOSC_ZAP_LIMIT", "%d", cfg.acosc_zap_limit);
	tpl_printf(vars, TPLADD, "TMP", "ACOSC_PENALTY%d", cfg.acosc_penalty);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
	tpl_printf(vars, TPLADD, "ACOSC_PENALTY_DURATION", "%d", cfg.acosc_penalty_duration);
	tpl_printf(vars, TPLADD, "ACOSC_DELAY", "%d", cfg.acosc_delay);

	return tpl_getTpl(vars, "CONFIGANTICASC");
}
#endif

static char *send_ncam_config(struct templatevars *vars, struct uriparams *params)
{

	setActiveMenu(vars, MNU_CONFIG);

	char *part = getParam(params, "part");
	if(!strcmp(part, "webif")) { return send_ncam_config_webif(vars, params); }
#ifdef MODULE_MONITOR
	else if(!strcmp(part, "monitor")) { return send_ncam_config_monitor(vars, params); }
#endif
#ifdef LCDSUPPORT
	else if(!strcmp(part, "lcd")) { return send_ncam_config_lcd(vars, params); }
#endif
#ifdef MODULE_CAMD33
	else if(!strcmp(part, "camd33")) { return send_ncam_config_camd33(vars, params); }
#endif
#ifdef MODULE_CAMD35
	else if(!strcmp(part, "camd35")) { return send_ncam_config_camd35(vars, params); }
#endif
#ifdef MODULE_CAMD35_TCP
	else if(!strcmp(part, "camd35tcp")) { return send_ncam_config_camd35tcp(vars, params); }
#endif
	else if(!strcmp(part, "cache")) { return send_ncam_config_cache(vars, params); }
#ifdef MODULE_NEWCAMD
	else if(!strcmp(part, "newcamd")) { return send_ncam_config_newcamd(vars, params); }
#endif
#ifdef MODULE_RADEGAST
	else if(!strcmp(part, "radegast")) { return send_ncam_config_radegast(vars, params); }
#endif
#ifdef MODULE_SCAM
	else if(!strcmp(part, "scam")) { return send_ncam_config_scam(vars, params); }
#endif
#ifdef MODULE_STREAMRELAY
	else if(!strcmp(part, "streamrelay")) { return send_ncam_config_streamrelay(vars, params); }
#endif
#ifdef MODULE_CCCAM
	else if(!strcmp(part, "cccam")) { return send_ncam_config_cccam(vars, params); }
#endif
#ifdef MODULE_GBOX
	else if(!strcmp(part, "gbox")) { return send_ncam_config_gbox(vars, params); }
#endif
#ifdef HAVE_DVBAPI
	else if(!strcmp(part, "dvbapi")) { return send_ncam_config_dvbapi(vars, params); }
#endif
#ifdef CS_ANTICASC
	else if(!strcmp(part, "anticasc")) { return send_ncam_config_anticasc(vars, params); }
#endif
#ifdef MODULE_SERIAL
	else if(!strcmp(part, "serial")) { return send_ncam_config_serial(vars, params); }
#endif
#ifdef WITH_LB
	else if(!strcmp(part, "loadbalancer")) { return send_ncam_config_loadbalancer(vars, params); }
#endif
	else { return send_ncam_config_global(vars, params); }
}

static void inactivate_reader(struct s_reader *rdr)
{
	rdr->enable = 0;
	if(rdr->client)
		{ restart_cardreader(rdr, 1); }
	else
		{ remove_reader_from_active(rdr); }
}

static bool picon_exists(char *name)
{
	char picon_name[255], path[255];
	char *tpl_path;
	tpl_path = cfg.http_piconpath ? cfg.http_piconpath : cfg.http_tpl;
	if(!tpl_path)
		{ return false; }
	snprintf(picon_name, sizeof(picon_name) - 1, "IC_%s", name);
	return cs_strlen(tpl_getTplPath(picon_name, tpl_path, path, sizeof(path) - 1)) && file_exists(path);
}

static void clear_rdr_stats(struct s_reader *rdr)
{
	int i;
	for(i = 0; i < 4; i++)
	{
		rdr->emmerror[i] = 0;
		rdr->emmwritten[i] = 0;
		rdr->emmskipped[i] = 0;
		rdr->emmblocked[i] = 0;
	}
	rdr->ecmsok = 0;
#ifdef CS_CACHEEX_AIO
	rdr->ecmsoklg = 0;
#endif
	rdr->ecmsnok = 0;
	rdr->ecmstout = 0;
	rdr->ecmshealthok = 0;
#ifdef CS_CACHEEX_AIO
	rdr->ecmshealthoklg = 0;
#endif
	rdr->ecmshealthnok = 0;
	rdr->ecmshealthtout = 0;
	rdr->ecmsfilteredhead = 0;
	rdr->ecmsfilteredlen = 0;
}

static void clear_all_rdr_stats(void)
{
	struct s_reader *rdr;
	cs_readlock(__func__, &readerlist_lock);
	LL_ITER itr = ll_iter_create(configured_readers);
	while((rdr = ll_iter_next(&itr)))
	{
		clear_rdr_stats(rdr);
	}
	cs_readunlock(__func__, &readerlist_lock);
}

static inline const char *webif_encode_value(struct templatevars *vars, const char *val, int32_t apicall)
{
	return (apicall == 2) ? json_encode(vars, val) : xml_encode(vars, val);
}

static void webif_append_cdata(struct templatevars *vars, const char *varname, const char *s)
{
	if(!s || !s[0]) { return; }
	size_t len = cs_strlen(s);
	size_t extra = 0;
	const char *p;
	for(p = s; (p = strstr(p, "]]>")) != NULL; p += 3)
		{ extra += 12; } /* "]]>" (3) -> "]]]]><![CDATA[>" (15) */
	char *out;
	if(!cs_malloc(&out, len + extra + 1)) { return; }
	size_t i = 0, pos = 0;
	while(i < len)
	{
		unsigned char c = (unsigned char)s[i];
		if(c == ']' && i + 2 < len && s[i + 1] == ']' && s[i + 2] == '>')
		{
			memcpy(out + pos, "]]]]><![CDATA[>", 15);
			pos += 15;
			i += 3;
		}
		else if(c < 32 && c != '\t' && c != '\n' && c != '\r')
		{
			i++;
		}
		else
		{
			out[pos++] = (char)c;
			i++;
		}
	}
	out[pos] = '\0';
	tpl_addVar(vars, TPLAPPEND, varname, out);
	NULLFREE(out);
}

static char *send_ncam_reader(struct templatevars *vars, struct uriparams *params, int32_t apicall)
{
	struct s_reader *rdr;
	int32_t i;
	uint8_t md5tmp[MD5_DIGEST_LENGTH];

	if(!apicall) { setActiveMenu(vars, MNU_READERS); }
	if(!apicall)
	{
		if(strcmp(getParam(params, "action"), "resetallrdrstats") == 0 && !webif_deny_readonly(vars))
		{
			clear_all_rdr_stats();
		}
	}
#ifdef CS_CACHEEX_AIO
	tpl_addVar(vars, TPLADD, "READERECMCOLS", "5");
#else
	tpl_addVar(vars, TPLADD, "READERECMCOLS", "4");
#endif
	tpl_addVar(vars, TPLADD, "READERACTIONCOLS", config_enabled(WITH_LB) ? "6" : "5");

	if(strcmp(getParam(params, "action"), "resetuserstats") == 0 && !webif_deny_readonly(vars))
	{
		clear_info_clients_stats();
	}
	if(strcmp(getParam(params, "action"), "resetreaderstats") == 0 && !webif_deny_readonly(vars))
	{
		clear_info_readers_stats();
	}
	if(strcmp(getParam(params, "action"), "reloadreaders") == 0)
	{
		if(!webif_deny_readonly(vars))
		{
			refresh_ncam(REFR_READERS);
			refresh_ncam(REFR_ACCOUNTS);
		}

	}
	if((strcmp(getParam(params, "action"), "disable") == 0) || (strcmp(getParam(params, "action"), "enable") == 0))
	{
		if(cfg.http_readonly)
		{
			tpl_addMsg(vars, "WebIf is in readonly mode. Enabling or disabling readers is not possible!");
		}
		else
		{
			rdr = get_reader_by_label(getParam(params, "label"));
			if(rdr)
			{
				if(strcmp(getParam(params, "action"), "enable") == 0)
				{
					if(!rdr->enable)
					{
						rdr->enable = 1;
					}
				}
				else
				{
					if(rdr->enable)
					{
						rdr->enable = 0;
					}
				}

				if(rdr->typ != R_GBOX)
					{
							restart_cardreader(rdr, 1);
					}
#ifdef MODULE_GBOX
				else
					{
						restart_gbox_peer(rdr->label, 0, 0);
						cs_log("gbox -> you must restart ncam so that setting becomes effective");
					}
#endif
				cs_log("reader %s %s by WebIf", rdr->label, rdr->enable == 1 ? "enabled":"disabled");

				if(write_server() != 0) { tpl_addMsg(vars, "Write Config failed!"); }
#ifdef MODULE_GBOX
				if(!is_network_reader(rdr) && !rdr->enable)
					{
						gbx_local_card_stat(LOCALCARDDISABLED, 0);
					}
#endif
			}
		}
	}

	if(strcmp(getParam(params, "action"), "delete") == 0)
	{
		if(cfg.http_readonly)
		{
			tpl_addMsg(vars, "WebIf is in readonly mode. No deletion will be made!");
		}
		else
		{
			rdr = get_reader_by_label(getParam(params, "label"));
			if(rdr)
			{
				inactivate_reader(rdr);
				cs_writelock(__func__, &readerlist_lock);
				ll_remove(configured_readers, rdr);
				cs_writeunlock(__func__, &readerlist_lock);

				free_reader(rdr);

				if(write_server() != 0) { tpl_addMsg(vars, "Write Config failed!"); }
			}
		}
	}

	if(strcmp(getParam(params, "action"), "reread") == 0 && !webif_deny_readonly(vars))
	{
		rdr = get_reader_by_label(getParam(params, "label"));
		if(rdr)
		{
			struct s_client *cl = rdr->client;
			//reset the counters
			for(i = 0; i < 4; i++)
			{
				rdr->emmerror[i] = 0;
				rdr->emmwritten[i] = 0;
				rdr->emmskipped[i] = 0;
				rdr->emmblocked[i] = 0;
			}

			if(rdr->enable == 1 && cl && cl->typ == 'r')
			{
				add_job(cl, ACTION_READER_CARDINFO, NULL, 0);
			}
		}
	}

	cs_readlock(__func__, &readerlist_lock);
	LL_ITER itr = ll_iter_create(configured_readers);

	if(!apicall)
	{
		for(i = 0, rdr = ll_iter_next(&itr); rdr && rdr->label[0]; rdr = ll_iter_next(&itr), i++) { ; }
		tpl_printf(vars, TPLADD, "NEXTREADER", "Reader-%d", i); //Next Readername
	}

	int jsondelimiter = 0;
	int existing_insert = 0;

	int32_t total_readers = 0;
	int32_t disabled_readers = 0;
	int32_t active_readers = 0;
	int32_t connected_readers = 0;

	ll_iter_reset(&itr); //going to iterate all configured readers
	while((rdr = ll_iter_next(&itr)))
	{
		const char *proto = reader_get_type_desc(rdr, 0);
		struct s_client *cl = rdr->client;
		if(rdr->label[0] && rdr->typ && !rdr->cccam_cfg_save)
		{
#ifdef CS_CACHEEX_AIO
			char *new_proto;
			if(rdr->cacheex.feature_bitfield || (cl && cl->c35_extmode > 1))
			{
				if(cs_malloc(&new_proto, cs_strlen(proto) + 10))
				{
					snprintf(new_proto, cs_strlen(proto) + 10, "%s (cx-aio)", proto);
				}
			}
#endif
			total_readers += 1;

			// used for API and WebIf
			tpl_addVar(vars, TPLADD, "READERNAME", xml_encode(vars, rdr->label));

			MD5((uint8_t *)rdr->label, cs_strlen(rdr->label), md5tmp);
			int z;
			tpl_addVar(vars, TPLADD, "LABELMD5","id_");
			for (z = 0; z < MD5_DIGEST_LENGTH; z++)
			{
				tpl_printf(vars, TPLAPPEND, "LABELMD5", "%02x", md5tmp[z]);
			}
#ifdef MODULE_GBOX
			if(apicall)
			{
				tpl_addVar(vars, TPLADD, "LASTGSMS", webif_encode_value(vars, rdr->last_gsms, apicall));
			}
#endif
			tpl_addVar(vars, TPLADD, "READERNAMEENC", urlencode(vars, rdr->label));
			if(!existing_insert)
			{
				tpl_printf(vars, TPLADD, "EXISTING_INS", "'%s'", urlencode(vars, rdr->label));
				existing_insert++;
			}
			else
			{
				tpl_printf(vars, TPLAPPEND, "EXISTING_INS", ",'%s'", urlencode(vars, rdr->label));
			}

			tpl_addVar(vars, TPLADD, "READERCLASS", rdr->enable ? "undefined" : "disabled");
			tpl_addVar(vars, TPLADD, "READERIP", "");
#ifdef CS_CACHEEX_AIO
			if(rdr->cacheex.feature_bitfield)
			{
				if(rdr->cacheex.feature_bitfield & 32)
					tpl_addVar(vars, TPLADD, "CLIENTPROTOTITLE", rdr->cacheex.aio_version);
				else if(cl->reader->cacheex.feature_bitfield)
					tpl_addVar(vars, TPLADD, "CLIENTPROTOTITLE", "[cx-aio < 9.2.3]");
				else
					tpl_addVar(vars, TPLADD, "CLIENTPROTOTITLE", "");
			}
#endif
			if(rdr->enable)
			{
				active_readers += 1;
				tpl_addVar(vars, TPLADD, "RSTATUS", "enabled");
			}
			else
			{
				disabled_readers += 1;
			}

			if(rdr->tcp_connected)
			{
				connected_readers += 1;
#ifdef CS_CACHEEX_AIO
				if(rdr->cacheex.feature_bitfield || (cl && cl->c35_extmode > 1))
				{
					proto = new_proto;
				}
#endif
				if(cfg.http_showpicons)
				{
					tpl_addVar(vars, TPLADD, "CLIENTPROTO", proto);
				}
				else
				{
					webif_add_client_proto(vars, rdr->client, proto, apicall);
				}

				if(rdr->card_status == CARD_INSERTED)
				{
					tpl_addVar(vars, TPLADDONCE, "RSTATUS", "online");
					tpl_addVar(vars, TPLADDONCE, "READERCLASS", "connected");
				}

				tpl_addVar(vars, TPLADD, "READERIP", cl ? cs_inet_ntoa(cl->ip) : "");
			}
			else
			{
				/* default initial values */
				tpl_addVar(vars, TPLADD, "CLIENTPROTO", proto);
				tpl_addVar(vars, TPLADD, "CLIENTPROTOSORT", "");
				tpl_addVar(vars, TPLADD, "CLIENTPROTOTITLE", "");
				tpl_addVar(vars, TPLADD, "PROTOICON", "");

				if(rdr->enable && !is_network_reader(rdr))
				{
					connected_readers += 1;
					if(rdr->card_status == CARD_INSERTED)
					{
						tpl_addVar(vars, TPLADDONCE, "READERCLASS", "connected");
					}
				}
				else
				{
					tpl_addVar(vars, TPLADD, "RSTATUS", "offline");
				}
			}

			if(rdr->description)
				tpl_printf(vars, TPLADD, "DESCRIPTION","%s(%s)",!apicall?"&#13;":"",xml_encode(vars, rdr->description));
			else
				tpl_addVar(vars, TPLADD, "DESCRIPTION", "");

			if(cfg.http_showpicons && !apicall)
			{
				tpl_addVar(vars, TPLADD, "READERBIT", tpl_getTpl(vars, picon_exists(xml_encode(vars, rdr->label)) ? "READERNAMEBIT" : "READERNOICON"));
#ifdef CS_CACHEEX_AIO
				if(picon_exists(xml_encode(vars, proto)))
				{
					tpl_addVar(vars, TPLADD, "CLIENTPROTO", proto);
					tpl_addVar(vars, TPLADD, "CLIENTPROTO", tpl_getTpl(vars, "READERCTYPBIT"));
				}
				else
				{
					tpl_addVar(vars, TPLADD, "CLIENTPROTO", tpl_getTpl(vars, "READERCTYPNOICON"));
				}
#else
				tpl_addVar(vars, TPLADD, "CLIENTPROTO", picon_exists(xml_encode(vars, reader_get_type_desc(rdr, 0))) ? tpl_getTpl(vars, "READERCTYPBIT") : tpl_getTpl(vars, "READERCTYPNOICON"));
#endif
			}
			else
				tpl_addVar(vars, TPLADD, "READERBIT", tpl_getTpl(vars, "READERLABEL"));

			char *value = mk_t_group(rdr->grp);
			tpl_addVar(vars, TPLADD, "GROUPS", value);
			free_mk_t(value);
			tpl_printf(vars, TPLADD, "EMMERRORUK", PRINTF_LOCAL_D, rdr->emmerror[UNKNOWN]);
			tpl_printf(vars, TPLADD, "EMMERRORG", PRINTF_LOCAL_D, rdr->emmerror[GLOBAL]);
			tpl_printf(vars, TPLADD, "EMMERRORS", PRINTF_LOCAL_D, rdr->emmerror[SHARED]);
			tpl_printf(vars, TPLADD, "EMMERRORUQ", PRINTF_LOCAL_D, rdr->emmerror[UNIQUE]);

			tpl_printf(vars, TPLADD, "EMMWRITTENUK", PRINTF_LOCAL_D, rdr->emmwritten[UNKNOWN]);
			tpl_printf(vars, TPLADD, "EMMWRITTENG", PRINTF_LOCAL_D, rdr->emmwritten[GLOBAL]);
			tpl_printf(vars, TPLADD, "EMMWRITTENS", PRINTF_LOCAL_D, rdr->emmwritten[SHARED]);
			tpl_printf(vars, TPLADD, "EMMWRITTENUQ", PRINTF_LOCAL_D, rdr->emmwritten[UNIQUE]);

			tpl_printf(vars, TPLADD, "EMMSKIPPEDUK", PRINTF_LOCAL_D, rdr->emmskipped[UNKNOWN]);
			tpl_printf(vars, TPLADD, "EMMSKIPPEDG", PRINTF_LOCAL_D, rdr->emmskipped[GLOBAL]);
			tpl_printf(vars, TPLADD, "EMMSKIPPEDS", PRINTF_LOCAL_D, rdr->emmskipped[SHARED]);
			tpl_printf(vars, TPLADD, "EMMSKIPPEDUQ", PRINTF_LOCAL_D, rdr->emmskipped[UNIQUE]);

			tpl_printf(vars, TPLADD, "EMMBLOCKEDUK", PRINTF_LOCAL_D, rdr->emmblocked[UNKNOWN]);
			tpl_printf(vars, TPLADD, "EMMBLOCKEDG", PRINTF_LOCAL_D, rdr->emmblocked[GLOBAL]);
			tpl_printf(vars, TPLADD, "EMMBLOCKEDS", PRINTF_LOCAL_D, rdr->emmblocked[SHARED]);
			tpl_printf(vars, TPLADD, "EMMBLOCKEDUQ", PRINTF_LOCAL_D, rdr->emmblocked[UNIQUE]);

			tpl_printf(vars, TPLADD, "ECMSOK", PRINTF_LOCAL_D, rdr->ecmsok);
			tpl_printf(vars, TPLADD, "ECMSOKREL", " (%.2f %%)", rdr->ecmshealthok);
#ifdef CS_CACHEEX_AIO
			tpl_printf(vars, TPLADD, "ECMSOKLG", PRINTF_LOCAL_U, rdr->ecmsoklg);
			tpl_printf(vars, TPLADD, "ECMSOKLGREL", " (%.2f %%)", rdr->ecmshealthoklg);
#endif
			tpl_printf(vars, TPLADD, "ECMSNOK", PRINTF_LOCAL_D, rdr->ecmsnok);
			tpl_printf(vars, TPLADD, "ECMSNOKREL", " (%.2f %%)",rdr->ecmshealthnok);
			tpl_printf(vars, TPLADD, "ECMSTOUT", PRINTF_LOCAL_D, rdr->ecmstout);
			tpl_printf(vars, TPLADD, "ECMSTOUTREL", " (%.2f %%)",rdr->ecmshealthtout);
			tpl_printf(vars, TPLADD, "ECMSFILTEREDHEAD", PRINTF_LOCAL_D, rdr->ecmsfilteredhead);
			tpl_printf(vars, TPLADD, "ECMSFILTEREDLEN", PRINTF_LOCAL_D, rdr->ecmsfilteredlen);
#ifdef WITH_LB
			tpl_printf(vars, TPLADD, "LBWEIGHT", "%d", rdr->lb_weight);
#endif
			if(!is_network_reader(rdr))    //reader is physical
			{
				tpl_addVar(vars, TPLADD, "REFRICO", "image?i=ICREF");
				tpl_addVar(vars, TPLADD, "READERREFRESH", tpl_getTpl(vars, "READERREFRESHBIT"));
				tpl_addVar(vars, TPLADD, "ENTICO", "image?i=ICENT");
				tpl_addVar(vars, TPLADD, "ENTITLEMENT", tpl_getTpl(vars, "READERENTITLEBIT"));
			}
			else
			{
				tpl_addVar(vars, TPLADD, "READERREFRESH", "");
				if(rdr->typ == R_CCCAM)
				{
					tpl_addVar(vars, TPLADD, "ENTICO", "image?i=ICENT");
					tpl_addVar(vars, TPLADD, "ENTITLEMENT", tpl_getTpl(vars, "READERENTITLEBIT"));
				}
				else
				{
					tpl_addVar(vars, TPLADD, "ENTITLEMENT", "");
				}
			}

			if(rdr->enable == 0)
			{
				tpl_addVar(vars, TPLADD, "SWITCHICO", "image?i=ICENA");
				tpl_addVar(vars, TPLADD, "SWITCHTITLE", "Enable");
				tpl_addVar(vars, TPLADD, "SWITCH", "enable");
				tpl_addVar(vars, TPLADD, "WRITEEMM", "");
			}
			else
			{
				tpl_addVar(vars, TPLADD, "SWITCHICO", "image?i=ICDIS");
				tpl_addVar(vars, TPLADD, "SWITCHTITLE", "Disable");
				tpl_addVar(vars, TPLADD, "SWITCH", "disable");

				tpl_addVar(vars, TPLADD, "EMMICO", "image?i=ICEMM");
				tpl_addVar(vars, TPLADD, "WRITEEMM", tpl_getTpl(vars, "READERWRITEEMMBIT"));
			}

			if(!apicall)
			{
				// Add to WebIf Template
				tpl_addVar(vars, TPLAPPEND, "READERLIST", tpl_getTpl(vars, "READERSBIT"));
			}
			else
			{

				// used only for API
				tpl_addVar(vars, TPLADD, "APIREADERENABLED", !rdr->enable ? "0" : "1");
				tpl_addVar(vars, TPLADD, "APIREADERTYPE", "");
				if(cl)
				{
					tpl_printf(vars, TPLADD, "APIREADERTYPE", "%c", cl->typ ? cl->typ : 'x');
				}

				if(apicall==1)
				{
					// Add to API Template
					tpl_addVar(vars, TPLAPPEND, "APIREADERLIST", tpl_getTpl(vars, "APIREADERSBIT"));
				}
				if(apicall==2)
				{
					tpl_printf(vars, TPLAPPEND, "APIREADERLIST","%s%s",jsondelimiter?",":"", tpl_getTpl(vars, "JSONREADERBIT"));
					jsondelimiter++;
				}
			}
#ifdef CS_CACHEEX_AIO
			if(rdr->cacheex.feature_bitfield || (cl && cl->c35_extmode > 1))
			{
				NULLFREE(new_proto);
			}
#endif
		}
	}
	cs_readunlock(__func__, &readerlist_lock);

	tpl_printf(vars, TPLADD, "TOTAL_READERS", "%d", total_readers);
	tpl_printf(vars, TPLADD, "TOTAL_DISABLED_READERS", "%d", disabled_readers);
	tpl_printf(vars, TPLADD, "TOTAL_ACTIVE_READERS", "%d", active_readers);
	tpl_printf(vars, TPLADD, "TOTAL_CONNECTED_READERS", "%d", connected_readers);

	//CM info
	tpl_addVar(vars, TPLADD, "DISPLAYUSERINFO", "hidden"); // no userinfo in readers
	set_ecm_info(vars);

	if(!apicall)
	{
#ifdef MODULE_CAMD33
		tpl_addVar(vars, TPLAPPEND, "ADDPROTOCOL", "<option>camd33</option>\n");
#endif
#ifdef MODULE_CAMD35
		tpl_addVar(vars, TPLAPPEND, "ADDPROTOCOL", "<option>cs357x</option>\n");
#endif
#ifdef MODULE_CAMD35_TCP
		tpl_addVar(vars, TPLAPPEND, "ADDPROTOCOL", "<option>cs378x</option>\n");
#endif
#ifdef MODULE_NEWCAMD
		tpl_addVar(vars, TPLAPPEND, "ADDPROTOCOL", "<option>newcamd</option>\n");
		tpl_addVar(vars, TPLAPPEND, "ADDPROTOCOL", "<option>newcamd524</option>\n");
		tpl_addVar(vars, TPLAPPEND, "ADDPROTOCOL", "<option>mgcamd</option>\n");
#endif
#ifdef MODULE_CCCAM
		tpl_addVar(vars, TPLAPPEND, "ADDPROTOCOL", "<option>cccam</option>\n");
#endif
#ifdef MODULE_GBOX
		tpl_addVar(vars, TPLAPPEND, "ADDPROTOCOL", "<option>gbox</option>\n");
		tpl_addVar(vars, TPLAPPEND, "ADDPROTOCOL", "<option>mbox</option>\n");
#endif
#ifdef MODULE_RADEGAST
		tpl_addVar(vars, TPLAPPEND, "ADDPROTOCOL", "<option>radegast</option>\n");
#endif
#ifdef MODULE_SERIAL
		tpl_addVar(vars, TPLAPPEND, "ADDPROTOCOL", "<option>serial</option>\n");
#endif
#ifdef MODULE_CONSTCW
		tpl_addVar(vars, TPLAPPEND, "ADDPROTOCOL", "<option>constcw</option>\n");
#endif
#ifdef MODULE_SCAM
		tpl_addVar(vars, TPLAPPEND, "ADDPROTOCOL", "<option>scam</option>\n");
#endif

		for(i = 0; cardreaders[i]; i++)
		{
			tpl_printf(vars, TPLAPPEND, "ADDPROTOCOL", "<option>%s</option>\n", xml_encode(vars, cardreaders[i]->desc));
		}
		return tpl_getTpl(vars, "READERS");
	}
	else
	{
		if(apicall == 1)
		{
			return tpl_getTpl(vars, "APIREADERS");
		}
		else
		{
			return tpl_getTpl(vars, "JSONREADER");
		}
	}
}

static char *send_ncam_reader_config(struct templatevars *vars, struct uriparams *params)
{
	int32_t i;
	int32_t apicall = 0;
	char *reader_ = getParam(params, "label");
	char *value;

	struct s_reader *rdr;

	tpl_add_group_limit_vars(vars);

	if(!apicall) { setActiveMenu(vars, MNU_READERS); }

	if(strcmp(getParam(params, "action"), "Add") == 0)
	{
		if(webif_deny_readonly(vars))
			{ return send_ncam_reader(vars, params, 0); }
		// Add new reader
		struct s_reader *newrdr, *existing;
		LL_ITER itr;
		bool duplicate = false;
		if(!cs_malloc(&newrdr, sizeof(struct s_reader))) { return "0"; }
		reader_set_defaults(newrdr);
		for(i = 0; i < (*params).paramcount; ++i)
		{
			if(strcmp((*params).params[i], "action"))
				{ chk_reader((*params).params[i], (*params).values[i], newrdr); }
		}
		if(!newrdr->label[0])
		{
			free_reader(newrdr);
			tpl_addMsg(vars, "Reader label must not be empty!");
			return send_ncam_reader(vars, params, 0);
		}
		module_reader_set(newrdr);
		newrdr->enable = 0; // do not start the reader because must configured before
		cs_writelock(__func__, &readerlist_lock);
		itr = ll_iter_create(configured_readers);
		while((existing = ll_iter_next(&itr)))
		{
			if(streq(existing->label, newrdr->label))
			{
				duplicate = true;
				break;
			}
		}
		if(duplicate)
		{
			cs_writeunlock(__func__, &readerlist_lock);
			free_reader(newrdr);
			tpl_addMsg(vars, "Reader label already exists!");
			return send_ncam_reader(vars, params, 0);
		}
		ll_append(configured_readers, newrdr);
		cs_writeunlock(__func__, &readerlist_lock);
		reader_ = newrdr->label;
		tpl_addMsg(vars, "New Reader has been added with default settings");
	}
	else if(strcmp(getParam(params, "action"), "Save") == 0)
	{
		if(!webif_deny_readonly(vars))
		{
			rdr = get_reader_by_label(getParam(params, "label"));
			if(!rdr)
			{
				tpl_addMsg(vars, "Reader does not exist!");
				return send_ncam_reader(vars, params, 0);
			}
			//if (is_network_reader(rdr))
			//  inactivate_reader(rdr); //Stop reader before reinitialization
			char servicelabels[1024] = "";
			char servicelabelslb[1024] = "";
			char servicelabelslbprio[1024] = "";

			for(i = 0; i < (*params).paramcount; ++i)
			{
				if((strcmp((*params).params[i], "reader")) && (strcmp((*params).params[i], "action")))
				{
					if(!strcmp((*params).params[i], "services"))
						{ snprintf(servicelabels + cs_strlen(servicelabels), sizeof(servicelabels) - cs_strlen(servicelabels), "%s,", (*params).values[i]); }
					else if(!strcmp((*params).params[i], "lb_whitelist_services"))
						{ snprintf(servicelabelslb + cs_strlen(servicelabelslb), sizeof(servicelabelslb) - cs_strlen(servicelabelslb), "%s,", (*params).values[i]); }
					else if(!strcmp((*params).params[i], "lb_priority_services"))
						{ snprintf(servicelabelslbprio + cs_strlen(servicelabelslbprio), sizeof(servicelabelslbprio) - cs_strlen(servicelabelslbprio), "%s,", (*params).values[i]); }
					else
						/*if(cs_strlen((*params).values[i]) > 0)*/
						{ chk_reader((*params).params[i], (*params).values[i], rdr); }
				}
				//printf("param %s value %s\n",(*params).params[i], (*params).values[i]);
			}
			chk_reader("services", servicelabels, rdr);
			chk_reader("lb_whitelist_services", servicelabelslb, rdr);
			chk_reader("lb_priority_services", servicelabelslbprio, rdr);

			if(write_server() != 0) { tpl_addMsg(vars, "Write Config failed!"); } else { tpl_addMsg(vars, "Reader config updated and saved"); }

			if(is_network_reader(rdr) || rdr->typ == R_EMU)    //physical readers make trouble if re-started
			{
				if(rdr->typ != R_GBOX)
				{
					restart_cardreader(rdr, 1);
				}
#ifdef MODULE_GBOX
				else
				{
					//cs_log("SAVE - single gbox reader %s restarted by WebIf", rdr->label);
					restart_gbox_peer(rdr->label, 0, 0);
				}
#endif
			}
		}
	}

	rdr = get_reader_by_label(reader_);
	if(!rdr)
	{
		tpl_addMsg(vars, "Reader does not exist!");
		return send_ncam_reader(vars, params, 0);
	}

	// Label, Description
	tpl_addVar(vars, TPLADD, "READERNAME", xml_encode(vars, rdr->label));
	tpl_addVar(vars, TPLADD, "DESCRIPTION", xml_encode(vars, rdr->description));

	// enabled
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "ENABLED", (rdr->enable == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "ENABLEDVALUE", (rdr->enable == 1) ? "1" : "0");
	}

	tpl_addVar(vars, TPLADD, "PASSWORD", xml_encode(vars, rdr->r_pwd));
	tpl_addVar(vars, TPLADD, "USERNAME", xml_encode(vars, rdr->r_usr));
	tpl_addVar(vars, TPLADD, "PASS", xml_encode(vars, rdr->r_pwd));

#ifdef WITH_CARDLIST
	tpl_printf(vars, TPLADD, "TMP", "CARDLISTSELECTED%d", rdr->cardlist);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
#endif

	// Key Newcamd
	for(i = 0; i < (int32_t)sizeof(rdr->ncd_key); i++)
		{ tpl_printf(vars, TPLAPPEND, "NCD_KEY", "%02X", rdr->ncd_key[i]); }

	// Pincode
	tpl_addVar(vars, TPLADD, "PINCODE", xml_encode(vars, rdr->pincode));

	// Emmfile Path
	if(rdr->emmfile) { tpl_addVar(vars, TPLADD, "EMMFILE", xml_encode(vars, (char *)rdr->emmfile)); }

	// Inactivity timeout
	tpl_printf(vars, TPLADD, "INACTIVITYTIMEOUT", "%d", rdr->tcp_ito);

	// Receive timeout
	tpl_printf(vars, TPLADD, "RECEIVETIMEOUT", "%d", rdr->tcp_rto);

	// keepalive
	tpl_addVar(vars, TPLADD, "RDRKEEPALIVE", (rdr->keepalive == 1) ? "checked" : "");

	// Connect on init (newcamd)
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "CONNECTONINITCHECKED", (rdr->ncd_connect_on_init == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "CONNECTONINITCHECKED", (rdr->ncd_connect_on_init == 1) ? "1" : "0");
	}

	// Reset Cycle
	tpl_printf(vars, TPLADD, "RESETCYCLE", "%d", rdr->resetcycle);
	// reset cycle mode
	tpl_addVar(vars, TPLADD, "RESTARTFORRESETCYCLECHCECKED", (rdr->restartforresetcycle == 1) ? "checked" : "");

	// Auto Restart after
	tpl_printf(vars, TPLADD, "AUTORESTARTSECONDS", "%d", rdr->autorestartseconds);

	// Disable Serverfilter
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "DISABLESERVERFILTERCHECKED", (rdr->ncd_disable_server_filt == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "DISABLESERVERFILTERVALUE", (rdr->ncd_disable_server_filt == 1) ? "1" : "0");
	}

	// Stealth mode
	if(!apicall)
	{
		tpl_printf(vars, TPLADD, "TMP", "NDCSTEALTHSELECTED%d", rdr->ncd_stealth);
		tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
	}
	else
	{
		tpl_printf(vars, TPLADD, "NDCSTEALTHSELECTEDVALUE", "%d", rdr->ncd_stealth);
	}

#ifdef MODULE_GHTTP
	// Use SSL
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "USESSLCHECKED", (rdr->ghttp_use_ssl == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "USESSLVALUE", (rdr->ghttp_use_ssl == 1) ? "1" : "0");
	}
#endif

	// IPv4 force
	if (!apicall)
	{
		tpl_addVar(vars, TPLADD, "IPV4FORCE", (rdr->ipv4force == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "IPV4FORCE", (rdr->ipv4force == 1) ? "1" : "0");
	}

	// Fallback
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "FALLBACKCHECKED", (rdr->fallback == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "FALLBACKVALUE", (rdr->fallback == 1) ? "1" : "0");
	}

	// Fallback per caid
	value = mk_t_ftab(&rdr->fallback_percaid);
	tpl_addVar(vars, TPLADD, "FALLBACK_PERCAID", value);
	free_mk_t(value);

	// disable checksum test only for selected caid/provid
	value = mk_t_ftab(&rdr->disablecrccws_only_for);
	tpl_addVar(vars, TPLADD, "IGN_CHKSUM_ONLYFOR", value);
	free_mk_t(value);

#ifdef WITH_LB
		tpl_addVar(vars, TPLADD, "LBFORCEFALLBACK", (rdr->lb_force_fallback == 1) ? "checked" : "");
#endif

#ifdef CS_CACHEEX
	// Cacheex
	if(!apicall)
	{
		tpl_printf(vars, TPLADD, "TMP", "CACHEEXSELECTED%d", rdr->cacheex.mode);
		tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
	}
	else
	{
		tpl_printf(vars, TPLADD, "CACHEEX", "%d", rdr->cacheex.mode);
	}
	tpl_printf(vars, TPLADD, "CACHEEX_MAXHOP", "%d", rdr->cacheex.maxhop);
#ifdef CS_CACHEEX_AIO
	tpl_printf(vars, TPLADD, "CACHEEX_MAXHOP_LG", "%d", rdr->cacheex.maxhop_lg);
#endif
	cacheex_filter_rdlock();
	value = mk_t_cacheex_hitvaluetab(&rdr->cacheex.filter_caidtab);
	cacheex_filter_unlock();
	//if (cs_strlen(value) > 0)
	tpl_printf(vars, TPLADD, "CACHEEX_ECM_FILTER", "%s", value);
	free_mk_t(value);

	tpl_addVar(vars, TPLADD, "DCCHECKED", (rdr->cacheex.drop_csp == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "ARCHECKED", (rdr->cacheex.allow_request == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "AFCHECKED", (rdr->cacheex.allow_filter == 1) ? "checked" : "");
#ifdef CS_CACHEEX_AIO
	tpl_addVar(vars, TPLADD, "AMCHECKED", (rdr->cacheex.allow_maxhop == 1) ? "checked" : "");
#endif
	tpl_addVar(vars, TPLADD, "BLOCKFAKECWSCHECKED", (rdr->cacheex.block_fakecws == 1) ? "checked" : "");
#ifdef CS_CACHEEX_AIO
	tpl_addVar(vars, TPLADD, "USECWCHECKFORPUSHCHECKED", (rdr->cacheex.cw_check_for_push == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "LGONLYREMOTESETTINGSCHECKED", (rdr->cacheex.lg_only_remote_settings == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "LOCALGENERATEDONLYCHECKED", (rdr->cacheex.localgenerated_only == 1) ? "checked" : "");

	cacheex_filter_rdlock();
	value = mk_t_ftab(&rdr->cacheex.lg_only_tab);
	cacheex_filter_unlock();
	tpl_addVar(vars, TPLADD, "LGONLYTAB", value);
	free_mk_t(value);

	tpl_addVar(vars, TPLADD, "LOCALGENERATEDONLYINCHECKED", (rdr->cacheex.localgenerated_only_in == 1) ? "checked" : "");

	tpl_addVar(vars, TPLADD, "LGONLYINAIOONLYCHECKED", (rdr->cacheex.lg_only_in_aio_only == 1) ? "checked" : "");

	cacheex_filter_rdlock();
	value = mk_t_ftab(&rdr->cacheex.lg_only_in_tab);
	cacheex_filter_unlock();
	tpl_addVar(vars, TPLADD, "LGONLYINTAB", value);
	free_mk_t(value);

	cacheex_filter_rdlock();
	value = mk_t_caidvaluetab(&rdr->cacheex.cacheex_nopushafter_tab);
	cacheex_filter_unlock();
	tpl_addVar(vars, TPLADD, "CACHEEXNOPUSHAFTER", value);
	free_mk_t(value);
#endif
#endif

	// BoxID
	if(rdr->boxid)
		{ tpl_printf(vars, TPLADD, "BOXID", "%08X", rdr->boxid); }

#ifdef READER_VIDEOGUARD
	// Filt 07
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "FIX07CHECKED", (rdr->fix_07 == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "FIX07VALUE", (rdr->fix_07 == 1) ? "1" : "0");
	}

	// Fix 9993
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "FIX9993CHECKED", (rdr->fix_9993 == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "FIX9993VALUE", (rdr->fix_9993 == 1) ? "1" : "0");
	}
#endif

	// Drop CWs with wrong checksum:
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "DROPBADCWSCHECKED", (rdr->dropbadcws == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "DROPBADCWSVALUE", (rdr->dropbadcws == 1) ? "1" : "0");
	}

	// Disable CWs checksum test:
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "DISABLECRCCWSCHECKED", (rdr->disablecrccws == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "DISABLECRCCWSVALUE", (rdr->disablecrccws == 1) ? "1" : "0");
	}

#ifdef WITH_CARDREADER
	// Set reader to use GPIO
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "USE_GPIOCHECKED", rdr->use_gpio ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "USE_GPIOVALUE", rdr->use_gpio ? "1" : "0");
	}
#endif

	// AUdisabled
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "AUDISABLED", (rdr->audisabled == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "AUDISABLEDVALUE", (rdr->audisabled == 1) ? "1" : "0");
	}

	// AUprovid
	if(rdr->auprovid)
		{ tpl_printf(vars, TPLADD, "AUPROVID", "%06X", rdr->auprovid); }

	if(rdr->ecmnotfoundlimit)
		{ tpl_printf(vars, TPLADD, "ECMNOTFOUNDLIMIT", "%u", rdr->ecmnotfoundlimit); }

	if(rdr->ecmtimeoutlimit)
		{ tpl_printf(vars, TPLADD, "ECMTIMEOUTLIMIT", "%u", rdr->ecmtimeoutlimit); }

#ifdef READER_IRDETO
	// Force Irdeto
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "FORCEIRDETOCHECKED", (rdr->force_irdeto == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "FORCEIRDETOVALUE", (rdr->force_irdeto == 1) ? "1" : "0");
	}
#endif

#ifdef READER_CRYPTOWORKS
	// needsglobalfirst
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "NEEDSGLOBALFIRST", (rdr->needsglobalfirst == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "NEEDSGLOBALFIRST", (rdr->needsglobalfirst == 1) ? "1" : "0");
	}
#endif

#ifdef WITH_CARDREADER
	// RSA Key
	int32_t len = rdr->rsa_mod_length;
	if(len > 0)
	{
		for(i = 0; i < len; i++) { tpl_printf(vars, TPLAPPEND, "RSAKEY", "%02X", rdr->rsa_mod[i]); }
	}

	for(i = 0; i < rdr->rsa_mod_tiger_length; i++)
		{ tpl_printf(vars, TPLAPPEND, "RSAKEY_TIGER", "%02X", rdr->rsa_mod_tiger[i]); }

	// Tiger EMM Reassembly
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "TIGEREMMREASSEMBLY", (rdr->tiger_emm_reassembly == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "TIGEREMMREASSEMBLYVALUE", (rdr->tiger_emm_reassembly == 1) ? "1" : "0");
	}

	// Tiger Save EMM mode
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "TIGERSAVEEMMSEL0", (rdr->tiger_save_emm == 0) ? "selected" : "");
		tpl_addVar(vars, TPLADD, "TIGERSAVEEMMSEL1", (rdr->tiger_save_emm == 1) ? "selected" : "");
		tpl_addVar(vars, TPLADD, "TIGERSAVEEMMSEL2", (rdr->tiger_save_emm == 2) ? "selected" : "");
	}
	else
	{
		tpl_printf(vars, TPLADD, "TIGERSAVEEMMVALUE", "%d", rdr->tiger_save_emm);
	}

	// Tiger Round Keys
	for(i = 0; i < rdr->tiger_round_keys_length; i++)
		{ tpl_printf(vars, TPLAPPEND, "TIGER_ROUND_KEYS", "%02X", rdr->tiger_round_keys[i]); }

	// Tiger T0
	for(i = 0; i < rdr->tiger_t0_length; i++)
		{ tpl_printf(vars, TPLAPPEND, "TIGER_T0", "%02X", rdr->tiger_t0[i]); }

	// Tiger T1
	for(i = 0; i < rdr->tiger_t1_length; i++)
		{ tpl_printf(vars, TPLAPPEND, "TIGER_T1", "%02X", rdr->tiger_t1[i]); }

	// Tiger T2
	for(i = 0; i < rdr->tiger_t2_length; i++)
		{ tpl_printf(vars, TPLAPPEND, "TIGER_T2", "%02X", rdr->tiger_t2[i]); }

	// Tiger T3
	for(i = 0; i < rdr->tiger_t3_length; i++)
		{ tpl_printf(vars, TPLAPPEND, "TIGER_T3", "%02X", rdr->tiger_t3[i]); }

	// 3DES Key
	len = rdr->des_key_length;
	if(len > 0)
	{
		for(i = 0; i < len; i++) { tpl_printf(vars, TPLAPPEND, "DESKEY", "%02X", rdr->des_key[i]); }
	}

	// BoxKey
	len = rdr->boxkey_length;
	if(len > 0)
	{
		for(i = 0; i < len ; i++)
			{ tpl_printf(vars, TPLAPPEND, "BOXKEY", "%02X", rdr->boxkey[i]); }
	}
#endif
#ifdef READER_NAGRA_MERLIN
	// mod1 (CAK7)
	len = rdr->mod1_length;
	if(len > 0)
	{
		for(i = 0; i < len ; i++)
			{ tpl_printf(vars, TPLAPPEND, "MOD1", "%02X", rdr->mod1[i]); }
	}

	// data50 (CAK7)
	len = rdr->data50_length;
	if(len > 0)
	{
		for(i = 0; i < len ; i++)
			{ tpl_printf(vars, TPLAPPEND, "DATA50", "%02X", rdr->data50[i]); }
	}

	// mod50 (CAK7)
	len = rdr->mod50_length;
	if(len > 0)
	{
		for(i = 0; i < len ; i++)
			{ tpl_printf(vars, TPLAPPEND, "MOD50", "%02X", rdr->mod50[i]); }
	}

	// key60 (CAK7)
	len = rdr->key60_length;
	if(len > 0)
	{
		for(i = 0; i < len ; i++)
			{ tpl_printf(vars, TPLAPPEND, "KEY60", "%02X", rdr->key60[i]); }
	}

	// exp60 (CAK7)
	len = rdr->exp60_length;
	if(len > 0)
	{
		for(i = 0; i < len ; i++)
			{ tpl_printf(vars, TPLAPPEND, "EXP60", "%02X", rdr->exp60[i]); }
	}

	// nuid (CAK7)
	len = rdr->nuid_length;
	if(len > 0)
	{
		for(i = 0; i < len ; i++)
			{ tpl_printf(vars, TPLAPPEND, "NUID", "%02X", rdr->nuid[i]); }
	}

	// cwekey (CAK7)
	len = rdr->cwekey_length;
	if(len > 0)
	{
		for(i = 0; i < len ; i++)
			{ tpl_printf(vars, TPLAPPEND, "CWEKEY", "%02X", rdr->cwekey[i]); }
	}
#endif

#ifdef READER_VIDEOGUARD
	tpl_printf(vars, TPLADD, "TMP", "CARDSTARTDATEBASEMONTH%d", rdr->card_startdate_basemonth);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	tpl_printf(vars, TPLADD, "CARDSTARTDATEBASEYEAR", "%d", rdr->card_startdate_baseyear);

	tpl_printf(vars, TPLADD, "TMP", "CARDEXPIREDATEBASEMONTH%d", rdr->card_expiredate_basemonth);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	tpl_printf(vars, TPLADD, "CARDEXPIREDATEBASEYEAR", "%d", rdr->card_expiredate_baseyear);

	// ins7E
	if(rdr->ins7E[0x1A])
	{
		for(i = 0; i < 26 ; i++) { tpl_printf(vars, TPLAPPEND, "INS7E", "%02X", rdr->ins7E[i]); }
	}
	// ins42
	if(rdr->ins42[0x25])
	{
		for(i = 0; i < 37 ; i++) { tpl_printf(vars, TPLAPPEND, "INS42", "%02X", rdr->ins42[i]); }
	}

	// ins7E11
	if(rdr->ins7E11[0x01])
	{
		tpl_printf(vars, TPLAPPEND, "INS7E11", "%02X", rdr->ins7E11[0]);
	}

	// ins2e06
	if(rdr->ins2e06[0x04])
	{
		for(i = 0; i < 4 ; i++) { tpl_printf(vars, TPLAPPEND, "INS2E06", "%02X", rdr->ins2e06[i]); }
	}

	// k1 for generic pairing mode
	if(rdr->k1_generic[0x10])
	{
		for(i = 0; i < rdr->k1_generic[0x10] ; i++) { tpl_printf(vars, TPLAPPEND, "K1_GENERIC", "%02X", rdr->k1_generic[i]); }
	}

	// k1 for unique pairing mode
	if(rdr->k1_unique[0x10])
	{
		for(i = 0; i < rdr->k1_unique[0x10] ; i++) { tpl_printf(vars, TPLAPPEND, "K1_UNIQUE", "%02X", rdr->k1_unique[i]); }
	}
#endif

#ifdef WITH_CARDREADER
	// ATR
	if(rdr->atr[0])
		for(i = 0; i < rdr->atrlen / 2; i++)
			{ tpl_printf(vars, TPLAPPEND, "ATR", "%02X", rdr->atr[i]); }
#endif

	// ECM Whitelist
	value = mk_t_ecm_whitelist(&rdr->ecm_whitelist);
	tpl_addVar(vars, TPLADD, "ECMWHITELIST", value);
	free_mk_t(value);

	// ECM Header Whitelist
	value = mk_t_ecm_hdr_whitelist(&rdr->ecm_hdr_whitelist);
	tpl_addVar(vars, TPLADD, "ECMHEADERWHITELIST", value);
	free_mk_t(value);

#ifdef WITH_CARDREADER
	// Deprecated
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "DEPRECATEDCHECKED", (rdr->deprecated == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "DEPRECATEDVALUE", (rdr->deprecated == 1) ? "1" : "0");
	}

	// Smargopatch
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "SMARGOPATCHCHECKED", (rdr->smargopatch == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "SMARGOPATCHVALUE", (rdr->smargopatch == 1) ? "1" : "0");
	}

	// Autospeed
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "AUTOSPEEDCHECKED", (rdr->autospeed == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "AUTOSPEEDVALUE", (rdr->autospeed == 1) ? "1" : "0");
	}
	// sc8in1 dtrrts patch
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "SC8IN1DTRRTSPATCHCHECKED", (rdr->sc8in1_dtrrts_patch == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "SC8IN1DTRRTSPATCHVALUE", (rdr->sc8in1_dtrrts_patch == 1) ? "1" : "0");
	}

#ifdef READER_VIACCESS
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "READOLDCLASSES", (rdr->read_old_classes == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "READOLDCLASSES", (rdr->read_old_classes == 1) ? "1" : "0");
	}
#endif
	// ECM ending with
	tpl_printf(vars, TPLADD, "TMP", "ECMENDING%d", rdr->ecmending);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	// Detect
	if(rdr->detect & 0x80)
		{ tpl_printf(vars, TPLADD, "DETECT", "!%s", RDR_CD_TXT[rdr->detect & 0x7f]); }
	else
		{ tpl_addVar(vars, TPLADD, "DETECT", RDR_CD_TXT[rdr->detect & 0x7f]); }
#endif

	// Ratelimit
	if(rdr->ratelimitecm)
	{
		tpl_printf(vars, TPLADD, "RATELIMITECM", "%d", rdr->ratelimitecm);
		// ECMUNIQUE
		if(!apicall)
		{
			tpl_addVar(vars, TPLADD, "ECMUNIQUECHECKED", (rdr->ecmunique == 1) ? "checked" : "");
		}
		else
		{
			tpl_addVar(vars, TPLADD, "ECMUNIQUE", (rdr->ecmunique == 1) ? "1" : "0");
		}
		tpl_printf(vars, TPLADD, "RATELIMITTIME", "%d", rdr->ratelimittime);
		tpl_printf(vars, TPLADD, "SRVIDHOLDTIME", "%d", rdr->srvidholdtime);
	}
	// Cooldown
	if(rdr->cooldown[0] && rdr->cooldown[1])
	{
		tpl_printf(vars, TPLADD, "COOLDOWNDELAY", "%d", rdr->cooldown[0]);
		tpl_printf(vars, TPLADD, "COOLDOWNTIME", "%d", rdr->cooldown[1]);
	}
	// Max parallel services
	tpl_printf(vars, TPLADD, "MAXPARALLEL", "%d", rdr->maxparallel);
	// Parallelfactor: format as float with dot (comma would break URL parameters)
	tpl_printf(vars, TPLADD, "PARALLELFACTOR", "%.1f", rdr->parallelfactor >= 0 ? rdr->parallelfactor : 2.0);
	tpl_printf(vars, TPLADD, "PARALLELTIMEOUT", "%d", rdr->paralleltimeout);
#ifdef WITH_CARDREADER
	// Frequencies
	tpl_printf(vars, TPLADD, "MHZ", "%d", rdr->mhz);
	tpl_printf(vars, TPLADD, "CARDMHZ", "%d", rdr->cardmhz);
#endif
	// Device
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "DEVICE", xml_encode(vars, rdr->device));
	}
	else
	{
		tpl_addVar(vars, TPLADD, "DEVICE", rdr->device);
	}

	if(rdr->r_port)
		{ tpl_printf(vars, TPLAPPEND, "DEVICE", ",%d", rdr->r_port); }
	if(rdr->l_port)
	{
		if(rdr->r_port)
			{ tpl_printf(vars, TPLAPPEND, "DEVICE", ",%d", rdr->l_port); }
		else
			{ tpl_printf(vars, TPLAPPEND, "DEVICE", ",,%d", rdr->l_port); }
	}

	// Group
	value = mk_t_group(rdr->grp);
	tpl_addVar(vars, TPLADD, "GRP", value);
	free_mk_t(value);

#ifdef WITH_LB
	if(rdr->lb_weight)
		{ tpl_printf(vars, TPLADD, "LBWEIGHT", "%d", rdr->lb_weight); }
#endif

	//services
	if(!apicall)
	{
		struct s_sidtab *sidtab = cfg.sidtab;
		//build matrix
		i = 0;
		while(sidtab != NULL)
		{
			tpl_addVar(vars, TPLADD, "SIDLABEL", xml_encode(vars, sidtab->label));
			if(i < MAX_SIDBITS && (rdr->sidtabs.ok & ((SIDTABBITS)1 << i))) { tpl_addVar(vars, TPLADD, "CHECKED", "checked"); }
			else { tpl_addVar(vars, TPLADD, "CHECKED", ""); }
			tpl_addVar(vars, TPLAPPEND, "SIDS", tpl_getTpl(vars, "READERCONFIGSIDOKBIT"));
			if(i < MAX_SIDBITS && (rdr->sidtabs.no & ((SIDTABBITS)1 << i))) { tpl_addVar(vars, TPLADD, "CHECKED", "checked"); }
			else { tpl_addVar(vars, TPLADD, "CHECKED", ""); }
			tpl_addVar(vars, TPLAPPEND, "SIDS", tpl_getTpl(vars, "READERCONFIGSIDNOBIT"));
			if(i < MAX_SIDBITS && (rdr->lb_sidtabs.ok & ((SIDTABBITS)1 << i))) { tpl_addVar(vars, TPLADD, "CHECKED", "checked"); }
			else { tpl_addVar(vars, TPLADD, "CHECKED", ""); }
			tpl_addVar(vars, TPLAPPEND, "SIDS", tpl_getTpl(vars, "READERCONFIGSIDLBOKBIT"));
			if(i < MAX_SIDBITS && (rdr->lb_prio_sidtabs.ok & ((SIDTABBITS)1 << i))) { tpl_addVar(vars, TPLADD, "CHECKED", "checked"); }
			else { tpl_addVar(vars, TPLADD, "CHECKED", ""); }
			tpl_addVar(vars, TPLAPPEND, "SIDS", tpl_getTpl(vars, "READERCONFIGSIDLBPRIOOKBIT"));
			sidtab = sidtab->next;
			i++;
		}
		if(i){
			tpl_addVar(vars, TPLADD, "READERCONFIGSIDINS", tpl_getTpl(vars, "READERCONFIGSID"));
		}
	}
	else
	{
		value = mk_t_service(&rdr->sidtabs);
		if(cs_strlen(value) > 0)
			{ tpl_addVar(vars, TPLADD, "SERVICES", value); }
		free_mk_t(value);
	}

	// CAID
	value = mk_t_caidtab(&rdr->ctab);
	tpl_addVar(vars, TPLADD, "CAIDS", value);
	free_mk_t(value);

#ifdef READER_VIACCESS
	// AESkeys
	value = mk_t_aeskeys(rdr);
	tpl_addVar(vars, TPLADD, "AESKEYS", value);
	free_mk_t(value);
#endif

	//ident
	value = mk_t_ftab(&rdr->ftab);
	tpl_addVar(vars, TPLADD, "IDENTS", value);
	free_mk_t(value);

	//CHID
	value = mk_t_ftab(&rdr->fchid);
	tpl_addVar(vars, TPLADD, "CHIDS", value);
	free_mk_t(value);

	//Local cards
	value = mk_t_ftab(&rdr->localcards);
	tpl_addVar(vars, TPLADD, "LOCALCARDS", value);
	free_mk_t(value);

	//class
	value = mk_t_cltab(&rdr->cltab);
	tpl_addVar(vars, TPLADD, "CLASS", value);
	free_mk_t(value);

	if(rdr->cachemm || rdr->logemm)
		{ tpl_printf(vars, TPLADD, "EMMCACHE", "%d,%d,%d,%d", rdr->cachemm, rdr->rewritemm, rdr->logemm, rdr->deviceemm); }

	//savenano
	value = mk_t_nano(rdr->s_nano);
	tpl_addVar(vars, TPLADD, "SAVENANO", value);
	free_mk_t(value);

	//blocknano
	value = mk_t_nano(rdr->b_nano);
	tpl_addVar(vars, TPLADD, "BLOCKNANO", value);
	free_mk_t(value);

	// Blocke EMM
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "BLOCKEMMUNKNOWNCHK", (rdr->blockemm & EMM_UNKNOWN) ? "checked" : "");
		tpl_addVar(vars, TPLADD, "BLOCKEMMUNIQCHK", (rdr->blockemm & EMM_UNIQUE) ? "checked" : "");
		tpl_addVar(vars, TPLADD, "BLOCKEMMSHAREDCHK", (rdr->blockemm & EMM_SHARED) ? "checked" : "");
		tpl_addVar(vars, TPLADD, "BLOCKEMMGLOBALCHK", (rdr->blockemm & EMM_GLOBAL) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "BLOCKEMMUNKNOWNVALUE", (rdr->blockemm & EMM_UNKNOWN) ? "1" : "0");
		tpl_addVar(vars, TPLADD, "BLOCKEMMUNIQVALUE", (rdr->blockemm & EMM_UNIQUE) ? "1" : "0");
		tpl_addVar(vars, TPLADD, "BLOCKEMMSHAREDVALUE", (rdr->blockemm & EMM_SHARED) ? "1" : "0");
		tpl_addVar(vars, TPLADD, "BLOCKEMMGLOBALVALUE", (rdr->blockemm & EMM_GLOBAL) ? "1" : "0");
	}

	// Save EMM
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "SAVEEMMUNKNOWNCHK", (rdr->saveemm & EMM_UNKNOWN) ? "checked" : "");
		tpl_addVar(vars, TPLADD, "SAVEEMMUNIQCHK", (rdr->saveemm & EMM_UNIQUE) ? "checked" : "");
		tpl_addVar(vars, TPLADD, "SAVEEMMSHAREDCHK", (rdr->saveemm & EMM_SHARED) ? "checked" : "");
		tpl_addVar(vars, TPLADD, "SAVEEMMGLOBALCHK", (rdr->saveemm & EMM_GLOBAL) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "SAVEEMMUNKNOWNVALUE", (rdr->saveemm & EMM_UNKNOWN) ? "1" : "0");
		tpl_addVar(vars, TPLADD, "SAVEEMMUNIQVALUE", (rdr->saveemm & EMM_UNIQUE) ? "1" : "0");
		tpl_addVar(vars, TPLADD, "SAVEEMMSHAREDVALUE", (rdr->saveemm & EMM_SHARED) ? "1" : "0");
		tpl_addVar(vars, TPLADD, "SAVEEMMGLOBALVALUE", (rdr->saveemm & EMM_GLOBAL) ? "1" : "0");
	}

	value = mk_t_emmbylen(rdr);
	if(cs_strlen(value) > 0)
		{ tpl_addVar(vars, TPLADD, "BLOCKEMMBYLEN", value); }
	free_mk_t(value);

#ifdef MODULE_CCCAM
	if(!strcmp(rdr->cc_version, "2.0.9"))
	{
		tpl_addVar(vars, TPLADD, "CCCVERSIONSELECTED0", "selected");
	}
	else if(!strcmp(rdr->cc_version, "2.0.11"))
	{
		tpl_addVar(vars, TPLADD, "CCCVERSIONSELECTED1", "selected");
	}
	else if(!strcmp(rdr->cc_version, "2.1.1"))
	{
		tpl_addVar(vars, TPLADD, "CCCVERSIONSELECTED2", "selected");
	}
	else if(!strcmp(rdr->cc_version, "2.1.2"))
	{
		tpl_addVar(vars, TPLADD, "CCCVERSIONSELECTED3", "selected");
	}
	else if(!strcmp(rdr->cc_version, "2.1.3"))
	{
		tpl_addVar(vars, TPLADD, "CCCVERSIONSELECTED4", "selected");
	}
	else if(!strcmp(rdr->cc_version, "2.1.4"))
	{
		tpl_addVar(vars, TPLADD, "CCCVERSIONSELECTED5", "selected");
	}
	else if(!strcmp(rdr->cc_version, "2.2.0"))
	{
		tpl_addVar(vars, TPLADD, "CCCVERSIONSELECTED6", "selected");
	}
	else if(!strcmp(rdr->cc_version, "2.2.1"))
	{
		tpl_addVar(vars, TPLADD, "CCCVERSIONSELECTED7", "selected");
	}
	else if(!strcmp(rdr->cc_version, "2.3.0"))
	{
		tpl_addVar(vars, TPLADD, "CCCVERSIONSELECTED8", "selected");
	}
	else if(!strcmp(rdr->cc_version, "2.3.1"))
	{
		tpl_addVar(vars, TPLADD, "CCCVERSIONSELECTED9", "selected");
	}
	else if(!strcmp(rdr->cc_version, "2.3.2"))
	{
		tpl_addVar(vars, TPLADD, "CCCVERSIONSELECTED10", "selected");
	}
#endif

#ifdef READER_VIDEOGUARD
	tpl_printf(vars, TPLADD, "TMP", "NDSVERSION%d", rdr->ndsversion);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	tpl_printf(vars, TPLADD, "TMP", "NDSREADTIERS%d", rdr->readtiers);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
#endif
#ifdef READER_NAGRA
	tpl_printf(vars, TPLADD, "TMP", "NAGRAREAD%d", rdr->nagra_read);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	if(rdr->detect_seca_nagra_tunneled_card)
		{ tpl_addVar(vars, TPLADD, "NAGRADETECTSECACARDCHECKED", "checked"); }
#endif
#if defined(READER_STREAMGUARD) || defined(READER_TONGFANG) || defined(READER_JET)
	if(rdr->cas_version)
		{ tpl_printf(vars, TPLADD, "CASVERSION",  "%ld", rdr->cas_version & 0x00FFFFL); }
	tpl_printf(vars, TPLADD, "CASVERSIONFIXED",  (rdr->cas_version & 0x010000L) ? "checked" : "");
#endif

#ifdef READER_TONGFANG
	if(rdr->tongfang3_calibsn)
		{ tpl_printf(vars, TPLADD, "TONGFANGCALIBSN", "%08X", rdr->tongfang3_calibsn); }

	if(rdr->tongfang_boxid)
		{ tpl_printf(vars, TPLADD, "TONGFANGBOXID", "%08X", rdr->tongfang_boxid); }

	if(rdr->tongfang3_deskey_length > 0)
	{
		for(i = 0; i < rdr->tongfang3_deskey_length ; i++)
		{
			tpl_printf(vars, TPLAPPEND, "TONGFANGDESKEY", "%02X", rdr->tongfang3_deskey[i]);
		}
	}

	if(rdr->stbid_length > 0)
	{
		for(i = 0; i < rdr->stbid_length ; i++)
		{
			tpl_printf(vars, TPLAPPEND, "STBID", "%02X", rdr->stbid[i]);
		}
	}
#endif
#ifdef READER_JET
	for(i = 0; (size_t)i < sizeof(rdr->jet_authorize_id) && rdr->jet_authorize_id[i] == 0; i++);
	if((size_t)i <  sizeof(rdr->jet_authorize_id))
	{
		for(i = 0; (size_t)i <  sizeof(rdr->jet_authorize_id) ; i++)
			{ tpl_printf(vars, TPLAPPEND, "JETAUTHORIZEID", "%02X", rdr->jet_authorize_id[i]); }
	}
	tpl_addVar(vars, TPLADD, "JETFIXECM", (rdr->jet_fix_ecm == 1) ? "checked" : "");
#endif

#ifdef MODULE_CCCAM
	tpl_printf(vars, TPLADD, "CCCMAXHOPS",   "%d", rdr->cc_maxhops);
	tpl_printf(vars, TPLADD, "CCCMINDOWN",   "%d", rdr->cc_mindown);
	tpl_printf(vars, TPLADD, "CCCRESHARE",   "%d", rdr->cc_reshare);
	tpl_printf(vars, TPLADD, "RESHARE",      "%d", cfg.cc_reshare);
	tpl_printf(vars, TPLADD, "CCCRECONNECT", "%d", rdr->cc_reconnect);
	tpl_printf(vars, TPLADD, "CCCKEEPALIVEPING",   "%d", rdr->cc_keepaliveping);

	if(rdr->cc_want_emu)
		{ tpl_addVar(vars, TPLADD, "CCCWANTEMUCHECKED", "checked"); }
	if(rdr->cc_keepalive)
		{ tpl_addVar(vars, TPLADD, "KEEPALIVECHECKED", "checked"); }
#endif

#ifdef MODULE_GBOX
	tpl_printf(vars, TPLADD, "GBOXMAXDISTANCE",   "%d", rdr->gbox_maxdist);
	tpl_printf(vars, TPLADD, "GBOXMAXECMSEND",   "%d", rdr->gbox_maxecmsend);
	tpl_printf(vars, TPLADD, "GBOXRESHARE",   "%d", rdr->gbox_reshare);
	tpl_printf(vars, TPLADD, "PEERGBOXID",  "%04X", gbox_convert_password_to_id((uint32_t)a2i(rdr->r_pwd, 4)));
	tpl_addVar(vars, TPLADD, "PEERONLSTAT", (get_peer_onl_status(gbox_convert_password_to_id((uint32_t)a2i(rdr->r_pwd, 4)))) ? "checked" : "");
	tpl_printf(vars, TPLADD, "FORCEREMM", "%d", rdr->gbox_force_remm);
	tpl_printf(vars, TPLADD, "CMDHERE", rdr->send_offline_cmd ? "checked" : "");

	if(rdr->blockemm & 0x80)
		{
			tpl_addVar(vars, TPLADD, "REMMCNLDCHK", "checked");
			tpl_printf(vars, TPLADD, "GBOXREMMPEER", "%04X", rdr->gbox_remm_peer);
			tpl_addVar(vars, TPLADD, "REMMUNIQCHK", (rdr->blockemm & EMM_UNIQUE) ? "" : "checked");
			tpl_addVar(vars, TPLADD, "REMMSHAREDCHK", (rdr->blockemm & EMM_SHARED) ? "" : "checked");
			tpl_addVar(vars, TPLADD, "REMMGLOBALCHK", (rdr->blockemm & EMM_GLOBAL) ? "" : "checked");
			tpl_addVar(vars, TPLADD, "REMMEMMUNKNOWNCHK", (rdr->blockemm & EMM_UNKNOWN) ? "" : "checked");
		}
	if(rdr->gbox_gsms_peer)
		{
			tpl_addVar(vars, TPLADD, "LASTGSMS", xml_encode(vars, rdr->last_gsms));
			tpl_printf(vars, TPLADD, "GBOXGSMSPEER", "%04X", rdr->gbox_gsms_peer);
		}
#endif

#ifdef READER_DRECAS
	tpl_addVar(vars, TPLADD, "STMKEYS", xml_encode(vars, rdr->stmkeys));
#endif

#if defined(READER_DRE) || defined(READER_DRECAS)
	tpl_addVar(vars, TPLADD, "USERSCRIPT", xml_encode(vars, rdr->userscript));
#endif

#ifdef WITH_EMU
	//emu_auproviders
	value = mk_t_ftab(&rdr->emu_auproviders);
	tpl_addVar(vars, TPLADD, "EMUAUPROVIDERS", value);
	free_mk_t(value);

	// Date-coded BISS keys
	if(!apicall)
	{
		tpl_addVar(vars, TPLADD, "EMUDATECODEDENABLED", (rdr->emu_datecodedenabled == 1) ? "checked" : "");
	}
	else
	{
		tpl_addVar(vars, TPLADD, "EMUDATECODEDENABLED", (rdr->emu_datecodedenabled == 1) ? "1" : "0");
	}
#endif

	tpl_addVar(vars, TPLADD, "PROTOCOL", reader_get_type_desc(rdr, 0));
	tpl_addVar(vars, TPLADD, "READER_ECM_LOG_DIR", rdr->ecm_log_dir ? rdr->ecm_log_dir : "");
	char buf[8];
	snprintf(buf, sizeof(buf), "%d", rdr->ecm_range_start);
	tpl_addVar(vars, TPLADD, "READER_ECM_RANGE_START", buf);
	snprintf(buf, sizeof(buf), "%d", rdr->ecm_range_end);
	tpl_addVar(vars, TPLADD, "READER_ECM_RANGE_END", buf);
	tpl_addVar(vars, TPLADD, "ECM_LOG_ENABLED_CHECKED", 
		(rdr->ecm_log_enabled) ? "checked=\"checked\"" : "");
	tpl_addVar(vars, TPLADD, "ECMCW_LOGGING_TEMPLATE", tpl_getTpl(vars, "READERCONFIGECMCWLOGGING"));

	// Show only parameters which needed for the reader
	switch(rdr->typ)
	{
	case R_CONSTCW:
	case R_DB2COM1:
	case R_DB2COM2:
	case R_MOUSE :
	case R_DRECAS :
	case R_MP35:
	case R_SC8in1 :
	case R_SMART :
	case R_INTERNAL:
	case R_SERIAL :
	case R_PCSC :
		tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "READERCONFIGSTDHWREADERBIT"));
		break;
	case R_CAMD35 :
		tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "READERCONFIGCAMD35BIT"));
		break;
	case R_EMU :
		tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "READERCONFIGEMUBIT"));
#if defined WITH_EMU
		if(!apicall)
		{
			tpl_addVar(vars, TPLADD, "ECMDBMODESEL0", (rdr->ecmdb_mode == 0) ? "selected" : "");
			tpl_addVar(vars, TPLADD, "ECMDBMODESEL1", (rdr->ecmdb_mode == 1) ? "selected" : "");
		}
		else
		{
			tpl_printf(vars, TPLADD, "ECMDBMODEVALUE", "%d", rdr->ecmdb_mode);
		}
    
		if (rdr->ecmdb_path) {
			tpl_addVar(vars, TPLADD, "ECMDBPATH", rdr->ecmdb_path);
		}
    
		tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "READERCONFIGECMDB"));
		tpl_addVar(vars, TPLADD, "ECMCW_LOGGING_TEMPLATE", ""); // Hide ECM/CW Logging
#endif
		break;
	case R_CS378X :
		tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "READERCONFIGCS378XBIT"));
		break;
	case R_RADEGAST:
		tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "READERCONFIGRADEGASTBIT"));
		break;
	case R_SCAM:
		tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "READERCONFIGSCAMBIT"));
		break;
	case R_GHTTP:
		tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "READERCONFIGGHTTPBIT"));
		break;
	case R_GBOX:
		tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "READERCONFIGGBOXBIT"));
#if defined (MODULE_CCCAM) && defined (MODULE_GBOX)
		if(cfg.cc_gbx_reshare_en)
		{
			tpl_printf(vars, TPLADD, "GBOXCCCAMRESHARE", "%d", rdr->gbox_cccam_reshare);
			value = mk_t_ftab(&rdr->ccc_gbx_reshare_ident);
			tpl_addVar(vars, TPLADD, "CCCGBXRESHAREIDENT", value);
			free_mk_t(value);
			tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "GBOXCCCAMRESHAREBIT"));
		}
#endif
		tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "READERINFOGBOXREMM"));
		break;
	case R_NEWCAMD:
		if(rdr->ncd_proto == NCD_525)
		{
			tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "READERCONFIGNCD525BIT"));
		}
		else if(rdr->ncd_proto == NCD_524)
		{
			tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "READERCONFIGNCD524BIT"));
		}
		break;
#ifdef MODULE_CCCAM
	case R_CCCAM :
		tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "READERCONFIGCCCAMBIT"));
		break;
#endif
	default :
		tpl_addMsg(vars, "Error: protocol not resolvable");
		break;

	}

#ifdef MODULE_CCCAM
	if(rdr->typ != R_CCCAM && rdr->typ != R_GBOX)
	{
		tpl_printf(vars, TPLADD, "CCCHOP", "%d", rdr->cc_hop);
		tpl_addVar(vars, TPLAPPEND, "READERDEPENDINGCONFIG", tpl_getTpl(vars, "READERCONFIGHOPBIT"));
	}
#endif

	return tpl_getTpl(vars, "READERCONFIG");
}

static char *send_ncam_reader_stats(struct templatevars *vars, struct uriparams *params, int32_t apicall)
{

	if(!apicall) { setActiveMenu(vars, MNU_READERS); }

	int8_t error;
	struct s_client *cl = NULL;
	struct s_reader *rdr;

	rdr = get_reader_by_label(getParam(params, "label"));
	error = (rdr ? 0 : 1);

	if(!error && rdr)
	{
		cl = rdr->client;
		error = (cl ? 0 : 1);
	}

	if(error)
	{
		tpl_addVar(vars, TPLAPPEND, "READERSTATSROW", tpl_getTpl(vars, "READERSTATSROWBIT"));
		if(!apicall)
			{ return tpl_getTpl(vars, "READERSTATS"); }
		else
			{ return tpl_getTpl(vars, "APIREADERSTATS"); }
	}

#ifdef WITH_LB
	char *stxt[] = {"found", "cache1", "cache2", "cache3",
					"not found", "timeout", "sleeping",
					"fake", "invalid", "corrupt", "no card", "expdate",
					"disabled", "stopped"
				   };

	if(strcmp(getParam(params, "action"), "resetstat") == 0 && !webif_deny_readonly(vars))
	{
		char *rcs = getParam(params, "rc");
		int32_t retval = 0;
		if(cs_strlen(rcs) > 0)
		{
			int32_t rc_val = atoi(rcs);
			if(rc_val >= 0 && rc_val < (int32_t)ARRAY_SIZE(stxt))
			{
				int8_t rc = (int8_t)rc_val;
				retval = clean_stat_by_rc(rdr, rc, 0);
				cs_log("Reader %s stats %d %s entr%s deleted by WebIF from %s",
				   	rdr->label, retval, stxt[rc],
				   	retval == 1 ? "y" : "ies",
				   	cs_inet_ntoa(GET_IP()));
			}
		}
		else
		{
			clear_reader_stat(rdr);
			cs_log("Reader %s stats resetted by WebIF from %s", rdr->label, cs_inet_ntoa(GET_IP()));
		}

	}

	if(strcmp(getParam(params, "action"), "deleterecord") == 0 && !webif_deny_readonly(vars))
	{
		char *record = getParam(params, "record");
		if(cs_strlen(record) > 0)
		{
			int32_t retval = 0;
			uint32_t caid = 0, provid = 0, sid = 0, cid = 0, len = 0;
			if(sscanf(record, "%4x@%6x:%4x:%4x:%4x", &caid, &provid, &sid, &cid, &len) == 5)
			{
				retval = clean_stat_by_id(rdr, caid, provid, sid, cid, len);
				cs_log("Reader %s stats %d entr%s deleted by WebIF from %s",
					   rdr->label, retval,
					   retval == 1 ? "y" : "ies",
					   cs_inet_ntoa(GET_IP()));
			}
		}
	}

	if(strcmp(getParam(params, "action"), "updateecmlen") == 0 && !webif_deny_readonly(vars))
	{
		update_ecmlen_from_stat(rdr);
		write_server();
	}

#endif

	tpl_addVar(vars, TPLADD, "READERNAME", xml_encode(vars, rdr->label));
	tpl_addVar(vars, TPLADD, "LABEL", xml_encode(vars, rdr->label));
	tpl_addVar(vars, TPLADD, "ENCODEDLABEL", urlencode(vars, rdr->label));

	if(apicall)
	{
		int32_t i, emmcount = 0;
		char *ttxt[] = {"unknown", "unique", "shared", "global"};

		for(i = 0; i < 4; i++)
		{
			tpl_addVar(vars, TPLADD, "EMMRESULT", "error");
			tpl_addVar(vars, TPLADD, "EMMTYPE", ttxt[i]);
			tpl_printf(vars, TPLADD, "EMMCOUNT", "%d", rdr->emmerror[i]);
			tpl_addVar(vars, TPLAPPEND, "EMMSTATS", tpl_getTpl(vars, "APIREADERSTATSEMMBIT"));
			emmcount += rdr->emmerror[i];
			tpl_printf(vars, TPLADD, "TOTALERROR", "%d", emmcount);
		}
		emmcount = 0;
		for(i = 0; i < 4; i++)
		{
			tpl_addVar(vars, TPLADD, "EMMRESULT", "written");
			tpl_addVar(vars, TPLADD, "EMMTYPE", ttxt[i]);
			tpl_printf(vars, TPLADD, "EMMCOUNT", "%d", rdr->emmwritten[i]);
			tpl_addVar(vars, TPLAPPEND, "EMMSTATS", tpl_getTpl(vars, "APIREADERSTATSEMMBIT"));
			emmcount += rdr->emmwritten[i];
			tpl_printf(vars, TPLADD, "TOTALWRITTEN", "%d", emmcount);
		}
		emmcount = 0;
		for(i = 0; i < 4; i++)
		{
			tpl_addVar(vars, TPLADD, "EMMRESULT", "skipped");
			tpl_addVar(vars, TPLADD, "EMMTYPE", ttxt[i]);
			tpl_printf(vars, TPLADD, "EMMCOUNT", "%d", rdr->emmskipped[i]);
			tpl_addVar(vars, TPLAPPEND, "EMMSTATS", tpl_getTpl(vars, "APIREADERSTATSEMMBIT"));
			emmcount += rdr->emmskipped[i];
			tpl_printf(vars, TPLADD, "TOTALSKIPPED", "%d", emmcount);
		}
		emmcount = 0;
		for(i = 0; i < 4; i++)
		{
			tpl_addVar(vars, TPLADD, "EMMRESULT", "blocked");
			tpl_addVar(vars, TPLADD, "EMMTYPE", ttxt[i]);
			tpl_printf(vars, TPLADD, "EMMCOUNT", "%d", rdr->emmblocked[i]);
			tpl_addVar(vars, TPLAPPEND, "EMMSTATS", tpl_getTpl(vars, "APIREADERSTATSEMMBIT"));
			emmcount += rdr->emmblocked[i];
			tpl_printf(vars, TPLADD, "TOTALBLOCKED", "%d", emmcount);
		}
	}

	if(apicall)
	{
		char *txt = "UNDEF";
		switch(rdr->card_status)
		{
		case NO_CARD:
			if(rdr->typ == R_GBOX)
				{ txt = "ONL no crd"; }
			else
				{ txt = "OFF"; }
			break;
		case UNKNOWN:
			txt = "UNKNOWN";
			break;
		case READER_DEVICE_ERROR:
			txt = "READER DEVICE ERROR";
			break;
		case CARD_NEED_INIT:
				if(rdr->typ == R_GBOX)
				{	txt = "OFFLINE"; }
				else
				{ txt = "NEEDINIT"; }
			break;
		case CARD_INSERTED:
			if(cl->typ == 'p')
				{
					if(rdr->typ == R_GBOX)
						{ txt = "ONL w/crd"; }
					else
						{ txt = "CONNECTED"; }
				}
			else
				{ txt = "CARDOK"; }
			break;
		case CARD_FAILURE:
			txt = "ERROR";
			break;
		default:
			txt = "UNDEF";
		}
		tpl_addVar(vars, TPLADD, "READERSTATUS", txt);
		tpl_printf(vars, TPLADD, "READERCAID", "%04X", rdr->caid);
	}

	int32_t rowcount = 0;
	uint64_t ecmcount = 0;
	time_t lastaccess = 0;

#ifdef WITH_LB
	int32_t rc2hide = (-1);
	if(cs_strlen(getParam(params, "hide")) > 0)
		{ rc2hide = atoi(getParam(params, "hide")); }

	int32_t rc2show = (-1);
	if(cs_strlen(getParam(params, "show")) > 0)
		{ rc2show = atoi(getParam(params, "show")); }

	if(rdr->lb_stat)
	{
		int32_t statsize;
		cs_readlock(__func__, &rdr->lb_stat_lock);
		// @todo alno: sort by click, 0=ascending, 1=descending (maybe two buttons or reverse on second click)
		READER_STAT **statarray = get_sorted_stat_copy(rdr, 0, &statsize);
		char channame[CS_SERVICENAME_SIZE];
		for(; rowcount < statsize; ++rowcount)
		{
			READER_STAT *s = statarray[rowcount];
			if(!(s->rc == rc2hide) && ((rc2show == -1) || (s->rc == rc2show)))
			{
				struct tm lt;
				localtime_r(&s->last_received.time, &lt); // fixme we need walltime!
				ecmcount += s->ecm_count;
				const char *rc_txt = (s->rc >= 0 && s->rc < (int8_t)ARRAY_SIZE(stxt)) ? stxt[s->rc] : "unknown";
				if(!apicall)
				{
					tpl_printf(vars, TPLADD, "CHANNEL", "%04X@%06X:%04X:%04X", s->caid, s->prid, s->srvid, s->chid);
					tpl_addVar(vars, TPLADD, "CHANNELNAME", xml_encode(vars, get_servicename(cur_client(), s->srvid, s->prid, s->caid, channame, sizeof(channame))));
					tpl_printf(vars, TPLADD, "ECMLEN", "%04hX", s->ecmlen);
					tpl_addVar(vars, TPLADD, "RC", rc_txt);
					tpl_printf(vars, TPLADD, "TIME", PRINTF_LOCAL_D " ms", s->time_avg);
					if(s->time_stat[s->time_idx])
						{ tpl_printf(vars, TPLADD, "TIMELAST", PRINTF_LOCAL_D " ms", s->time_stat[s->time_idx]); }
					else
						{ tpl_addVar(vars, TPLADD, "TIMELAST", ""); }
					tpl_printf(vars, TPLADD, "COUNT", PRINTF_LOCAL_D, s->ecm_count);

					if(s->last_received.time)
					{
						tpl_printf(vars, TPLADD, "LAST", "%04d-%02d-%02d %02d:%02d:%02d", lt.tm_year + 1900, lt.tm_mon + 1, lt.tm_mday, lt.tm_hour, lt.tm_min, lt.tm_sec);

					}
					else
					{
						tpl_addVar(vars, TPLADD, "LAST", "never");
					}
				}
				else
				{
					tpl_printf(vars, TPLADD, "ECMCAID", "%04X", s->caid);
					tpl_printf(vars, TPLADD, "ECMPROVID", "%06X", s->prid);
					tpl_printf(vars, TPLADD, "ECMSRVID", "%04X", s->srvid);
					tpl_printf(vars, TPLADD, "ECMLEN", "%04hX", s->ecmlen);
					tpl_addVar(vars, TPLADD, "ECMCHANNELNAME", xml_encode(vars, get_servicename(cur_client(), s->srvid, s->prid, s->caid, channame, sizeof(channame))));
					tpl_printf(vars, TPLADD, "ECMTIME", PRINTF_LOCAL_D, s->time_avg);
					tpl_printf(vars, TPLADD, "ECMTIMELAST", PRINTF_LOCAL_D, s->time_stat[s->time_idx]);
					tpl_printf(vars, TPLADD, "ECMRC", "%d", s->rc);
					tpl_addVar(vars, TPLADD, "ECMRCS", rc_txt);
					if(s->last_received.time)
					{
						char tbuffer [30];
						strftime(tbuffer, 30, "%Y-%m-%dT%H:%M:%S%z", &lt);
						tpl_addVar(vars, TPLADD, "ECMLAST", tbuffer);
					}
					else
					{
						tpl_addVar(vars, TPLADD, "ECMLAST", "");
					}
					tpl_printf(vars, TPLADD, "ECMCOUNT", PRINTF_LOCAL_D, s->ecm_count);

					if(s->last_received.time > lastaccess)
						{ lastaccess = s->last_received.time; }
				}

				if(!apicall)
				{
					if(s->rc == E_NOTFOUND)
					{
						tpl_addVar(vars, TPLAPPEND, "READERSTATSROWNOTFOUND", tpl_getTpl(vars, "READERSTATSBIT"));
						tpl_addVar(vars, TPLADD, "RESETA", urlencode(vars, rdr->label));
						tpl_addVar(vars, TPLADD, "READERSTATSNFHEADLINE", tpl_getTpl(vars, "READERSTATSROWNOTFOUNDBIT"));
					}
					else if(s->rc == E_TIMEOUT)
					{
						tpl_addVar(vars, TPLAPPEND, "READERSTATSROWTIMEOUT", tpl_getTpl(vars, "READERSTATSBIT"));
						tpl_addVar(vars, TPLADD, "RESETB", urlencode(vars, rdr->label));
						tpl_addVar(vars, TPLADD, "READERSTATSTOHEADLINE", tpl_getTpl(vars, "READERSTATSROWTIMEOUTBIT"));
					}
					else if(s->rc == E_INVALID)
					{
						tpl_addVar(vars, TPLAPPEND, "READERSTATSROWINVALID", tpl_getTpl(vars, "READERSTATSBIT"));
						tpl_addVar(vars, TPLADD, "RESETC", urlencode(vars, rdr->label));
						tpl_addVar(vars, TPLADD, "READERSTATSIVHEADLINE", tpl_getTpl(vars, "READERSTATSROWINVALIDBIT"));
					}
					else
						{ tpl_addVar(vars, TPLAPPEND, "READERSTATSROWFOUND", tpl_getTpl(vars, "READERSTATSBIT")); }
				}
				else
				{

					tpl_addVar(vars, TPLAPPEND, "ECMSTATS", tpl_getTpl(vars, "APIREADERSTATSECMBIT"));
				}
			}
		}
		cs_readunlock(__func__, &rdr->lb_stat_lock);
		NULLFREE(statarray);
	}
	else
#endif
		tpl_addVar(vars, TPLAPPEND, "READERSTATSROW", tpl_getTpl(vars, "READERSTATSNOSTATS"));

	tpl_printf(vars, TPLADD, "ROWCOUNT", "%d", rowcount);

	if(lastaccess > 0)
	{
		char tbuffer [30];
		struct tm lt;
		localtime_r(&lastaccess, &lt);
		strftime(tbuffer, 30, "%Y-%m-%dT%H:%M:%S%z", &lt);
		tpl_addVar(vars, TPLADD, "LASTACCESS", tbuffer);
	}
	else
	{
		tpl_addVar(vars, TPLADD, "LASTACCESS", "");
	}

	if(apicall)
	{
		if(cl)
		{
			char *value = get_ecm_historystring(cl);
			tpl_addVar(vars, TPLADD, "ECMHISTORY", value);
			free_mk_t(value);
		}
	}

	tpl_printf(vars, TPLADD, "TOTALECM", useLocal ? "%'" PRIu64 : "%" PRIu64, ecmcount);

	if(!apicall)
		{ return tpl_getTpl(vars, "READERSTATS"); }
	else
		{ return tpl_getTpl(vars, "APIREADERSTATS"); }
}

static char *send_ncam_user_config(struct templatevars *vars, struct uriparams *params, int32_t apicall);

static char *send_ncam_user_config_edit(struct templatevars *vars, struct uriparams *params, int32_t apicall)
{
	struct s_auth *account, *ptr, *chk;
	char user[sizeof(first_client->account->usr)];

	int32_t i;
	int existing_insert = 0;

	tpl_add_group_limit_vars(vars);

	if(!apicall) { setActiveMenu(vars, MNU_USERS); }

	if(strcmp(getParam(params, "action"), "Save As") == 0) { cs_strncpy(user, getParam(params, "newuser"), sizeof(user)); }
	else { cs_strncpy(user, getParam(params, "user"), sizeof(user)); }

	account = NULL;
	for(chk = cfg.account; chk != NULL; chk = chk->next)
	{
		if(strcmp(user, chk->usr) == 0)
			{ account = chk; }
		if(!existing_insert)
		{
			tpl_printf(vars, TPLADD, "EXISTING_INS", "'%s'", urlencode(vars, chk->usr));
			existing_insert++;
		}
		else
		{
			tpl_printf(vars, TPLAPPEND, "EXISTING_INS", ",'%s'", urlencode(vars, chk->usr));
		}
	}

	// Create a new user only on explicit mutating actions (not bare GET)
	if(account == NULL)
	{
		const char *req_action = getParam(params, "action");
		if(strcmp(req_action, "Add") != 0 && strcmp(req_action, "Save") != 0 && strcmp(req_action, "Save As") != 0)
		{
			if(apicall)
			{
				tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "user not exist");
				return tpl_getTpl(vars, "APIERROR");
			}
			tpl_addMsg(vars, "User does not exist!");
			return send_ncam_user_config(vars, params, 0);
		}
		if(cfg.http_readonly)
		{
			if(apicall)
			{
				tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "API is in readonly mode");
				return tpl_getTpl(vars, "APIERROR");
			}
			webif_deny_readonly(vars);
			return send_ncam_user_config(vars, params, 0);
		}
		i = 1;
		while(cs_strlen(user) < 1)
		{
			snprintf(user, sizeof(user) / sizeof(char) - 1, "NEWUSER%d", i);
			for(account = cfg.account; account != NULL && strcmp(user, account->usr) != 0; account = account->next) { ; }
			if(account != NULL) { user[0] = '\0'; }
			++i;
		}
		if(!cs_malloc(&account, sizeof(struct s_auth))) { return "0"; }
		if(cfg.account == NULL) { cfg.account = account; }
		else
		{
			for(ptr = cfg.account; ptr != NULL && ptr->next != NULL; ptr = ptr->next) { ; }
			ptr->next = account;
		}
		account_set_defaults(account);
		account->disabled = 1;
		cs_strncpy((char *)account->usr, user, sizeof(account->usr));
		if(!account->grp)
			{ account->grp = 1; }
		if(write_userdb() != 0) { tpl_addMsg(vars, "Write Config failed!"); }
		else if(strcmp(getParam(params, "action"), "Save As") == 0) { tpl_addMsg(vars, "New user has been added with cloned settings"); }
		else { tpl_addMsg(vars, "New user has been added with default settings"); }
		// no need to refresh anything here as the account is disabled by default and there's no client with this new account anyway!
	}

	if((strcmp(getParam(params, "action"), "Save") == 0) || (strcmp(getParam(params, "action"), "Save As") == 0))
	{
		if(cfg.http_readonly)
		{
			if(apicall)
			{
				tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "API is in readonly mode");
				return tpl_getTpl(vars, "APIERROR");
			}
			webif_deny_readonly(vars);
		}
		else
		{
			char servicelabels[1024] = "";

			for(i = 0; i < (*params).paramcount; i++)
			{
				if((strcmp((*params).params[i], "action")) &&
						(strcmp((*params).params[i], "user")) &&
						(strcmp((*params).params[i], "newuser")) &&
						(strcmp((*params).params[i], "part")))
				{

					if(!strcmp((*params).params[i], "services"))
						{ snprintf(servicelabels + cs_strlen(servicelabels), sizeof(servicelabels) - cs_strlen(servicelabels), "%s,", (*params).values[i]); }
					else
						{ chk_account((*params).params[i], (*params).values[i], account); }
				}
			}
			chk_account("services", servicelabels, account);

			if(write_userdb() != 0) { tpl_addMsg(vars, "Write Config failed!"); }
			else if(strcmp(getParam(params, "action"), "Save As") != 0) { tpl_addMsg(vars, "User Account updated and saved"); }

			refresh_ncam(REFR_CLIENTS);
		}
	}

	tpl_addVar(vars, TPLADD, "USERNAME", xml_encode(vars, account->usr));
	tpl_addVar(vars, TPLADD, "PASSWORD", xml_encode(vars, account->pwd));
	tpl_addVar(vars, TPLADD, "DESCRIPTION", xml_encode(vars, account->description));

	//Disabled
	if(!apicall)
	{
		if(account->disabled)
			{ tpl_addVar(vars, TPLADD, "DISABLEDCHECKED", "checked"); }
	}
	else
	{
		tpl_printf(vars, TPLADD, "DISABLEDVALUE", "%d", account->disabled);
	}

	//Expirationdate
	struct tm timeinfo;
	cs_gmtime_r(&account->expirationdate, &timeinfo);
	char buf [80];
	strftime(buf, 80, "%Y-%m-%d", &timeinfo);
	if(strcmp(buf, "1970-01-01")) { tpl_addVar(vars, TPLADD, "EXPDATE", buf); }

	//Allowed TimeFrame
	char *allowedtf = mk_t_allowedtimeframe(account);
	tpl_printf(vars, TPLADD, "ALLOWEDTIMEFRAME", "%s", allowedtf);
	free_mk_t(allowedtf);

	//Group
	char *value = mk_t_group(account->grp);
	tpl_addVar(vars, TPLADD, "GROUPS", value);
	free_mk_t(value);

	// allowed protocols
	value = mk_t_allowedprotocols(account);
	tpl_addVar(vars, TPLADD, "ALLOWEDPROTOCOLS", value);
	free_mk_t(value);

	//Hostname
	tpl_addVar(vars, TPLADD, "DYNDNS", xml_encode(vars, account->dyndns));

	//Uniq
	if(!apicall)
	{
		tpl_printf(vars, TPLADD, "TMP", "UNIQSELECTED%d", account->uniq);
		tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
	}
	else
	{
		tpl_printf(vars, TPLADD, "UNIQVALUE", "%d", account->uniq);
	}

	//Sleep
	if(!account->tosleep) { tpl_addVar(vars, TPLADD, "SLEEP", "0"); }
	else { tpl_printf(vars, TPLADD, "SLEEP", "%d", account->tosleep); }

	//Monlevel selector
	if(!apicall)
	{
		tpl_printf(vars, TPLADD, "TMP", "MONSELECTED%d", account->monlvl);
		tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
	}
	else
	{
		tpl_printf(vars, TPLADD, "MONVALUE", "%d", account->monlvl);
	}

	//Au
	if(account->autoau == 1)
		{ tpl_addVar(vars, TPLADD, "AUREADER", "1"); }
	else if(account->aureader_list)
	{
		value = mk_t_aureader(account);
		tpl_addVar(vars, TPLADD, "AUREADER", value);
		free_mk_t(value);
	}

	if(!apicall)
	{
		/* SERVICES */
		struct s_sidtab *sidtab = cfg.sidtab;
		//build matrix
		i = 0;
		while(sidtab != NULL)
		{
			tpl_addVar(vars, TPLADD, "SIDLABEL", xml_encode(vars, sidtab->label));
			if(i < MAX_SIDBITS && (account->sidtabs.ok & ((SIDTABBITS)1 << i))) { tpl_addVar(vars, TPLADD, "CHECKED", "checked"); }
			else { tpl_addVar(vars, TPLADD, "CHECKED", ""); }
			tpl_addVar(vars, TPLAPPEND, "SIDS", tpl_getTpl(vars, "USEREDITSIDOKBIT"));
			if(i < MAX_SIDBITS && (account->sidtabs.no & ((SIDTABBITS)1 << i))) { tpl_addVar(vars, TPLADD, "CHECKED", "checked"); }
			else { tpl_addVar(vars, TPLADD, "CHECKED", ""); }
			tpl_addVar(vars, TPLAPPEND, "SIDS", tpl_getTpl(vars, "USEREDITSIDNOBIT"));
			sidtab = sidtab->next;
			i++;
		}
		if(i){
			tpl_addVar(vars, TPLADD, "USEREDITSIDINS", tpl_getTpl(vars, "USEREDITSID"));
		}
	}
	else
	{
		value = mk_t_service(&account->sidtabs);
		if(cs_strlen(value) > 0)
			{ tpl_addVar(vars, TPLADD, "SERVICES", value); }
		free_mk_t(value);
	}

	// CAID
	value = mk_t_caidtab(&account->ctab);
	tpl_addVar(vars, TPLADD, "CAIDS", value);
	free_mk_t(value);

	//ident
	value = mk_t_ftab(&account->ftab);
	tpl_addVar(vars, TPLADD, "IDENTS", value);
	free_mk_t(value);

	//CHID
	value = mk_t_ftab(&account->fchid);
	tpl_addVar(vars, TPLADD, "CHIDS",  value);
	free_mk_t(value);

	//class
	value = mk_t_cltab(&account->cltab);
	tpl_addVar(vars, TPLADD, "CLASS", value);
	free_mk_t(value);

	//Betatunnel
	value = mk_t_tuntab(&account->ttab);
	tpl_addVar(vars, TPLADD, "BETATUNNELS", value);
	free_mk_t(value);

	//SUPPRESSCMD08
	if(!apicall)
	{
		if(account->c35_suppresscmd08)
			{ tpl_addVar(vars, TPLADD, "SUPPRESSCMD08", "selected"); }
	}
	else
	{
		tpl_printf(vars, TPLADD, "SUPPRESSCMD08VALUE", "%d", account->c35_suppresscmd08);
	}

	//Sleepsend
	tpl_printf(vars, TPLADD, "SLEEPSENDVALUE", "%d", account->c35_sleepsend);
	if(account->c35_sleepsend)
	{
		tpl_printf(vars, TPLADD, "SLEEPSEND", "selected");
	}

	//max_connections
	tpl_printf(vars, TPLADD, "MAXCONNECTIONS", "%d", account->max_connections);

	//User Max Idle
	tpl_printf(vars, TPLADD, "UMAXIDLE", "%d", account->umaxidle);

	//EMM Reassembly selector
	if(!apicall)
	{
		tpl_printf(vars, TPLADD, "TMP", "EMMRSELECTED%d", account->emm_reassembly);
		tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
	}
	else
	{
		tpl_printf(vars, TPLADD, "EMMRVALUE", "%d", account->emm_reassembly);
	}

	//Prefer local cards
	if(!apicall)
	{
		tpl_printf(vars, TPLADD, "TMP", "PREFERLOCALCARDS%d", account->preferlocalcards);
		tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
		char *tmp = NULL;
		switch(cfg.preferlocalcards)
		{
		case -1:
			tmp = "-1 - Use Global prefer local cards";
			break;
		case 0:
			tmp = "0 - local cards like proxied";
			break;
		case 1:
			tmp = "1 - prefer cache-ex then local cards";
			break;
		case 2:
			tmp = "2 - prefer local cards above cache-ex";
			break;
		}
		tpl_addVar(vars, TPLADD, "CFGPREFERLOCALCARDS", tmp);
	}
	else
	{
		tpl_printf(vars, TPLADD, "PREFERLOCALCARDSVALUE", "%d", account->preferlocalcards);
	}

#ifdef CS_CACHEEX
	// Cacheex
	if(!apicall)
	{
		tpl_printf(vars, TPLADD, "TMP", "CACHEEXSELECTED%d", account->cacheex.mode);
		tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
	}
	else
	{
		tpl_printf(vars, TPLADD, "CACHEEX", "%d", account->cacheex.mode);
	}
	tpl_printf(vars, TPLADD, "CACHEEX_MAXHOP", "%d", account->cacheex.maxhop);
#ifdef CS_CACHEEX_AIO
	tpl_printf(vars, TPLADD, "CACHEEX_MAXHOP_LG", "%d", account->cacheex.maxhop_lg);
#endif
	cacheex_filter_rdlock();
	value = mk_t_cacheex_hitvaluetab(&account->cacheex.filter_caidtab);
	cacheex_filter_unlock();
	//if (cs_strlen(value) > 0)
	tpl_printf(vars, TPLADD, "CACHEEX_ECM_FILTER", "%s", value);
	free_mk_t(value);

	tpl_addVar(vars, TPLADD, "DCCHECKED", (account->cacheex.drop_csp == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "ARCHECKED", (account->cacheex.allow_request == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "AFCHECKED", (account->cacheex.allow_filter == 1) ? "checked" : "");
#ifdef CS_CACHEEX_AIO
	tpl_addVar(vars, TPLADD, "AMCHECKED", (account->cacheex.allow_maxhop == 1) ? "checked" : "");
#endif
	tpl_addVar(vars, TPLADD, "BLOCKFAKECWSCHECKED", (account->cacheex.block_fakecws == 1) ? "checked" : "");
#ifdef CS_CACHEEX_AIO
	tpl_addVar(vars, TPLADD, "USECWCHECKFORPUSHCHECKED", (account->cacheex.cw_check_for_push == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "LGONLYREMOTESETTINGSCHECKED", (account->cacheex.lg_only_remote_settings == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "LOCALGENERATEDONLYCHECKED", (account->cacheex.localgenerated_only == 1) ? "checked" : "");

	cacheex_filter_rdlock();
	value = mk_t_ftab(&account->cacheex.lg_only_tab);
	cacheex_filter_unlock();
	tpl_addVar(vars, TPLADD, "LGONLYTAB", value);
	free_mk_t(value);

	tpl_addVar(vars, TPLADD, "LOCALGENERATEDONLYINCHECKED", (account->cacheex.localgenerated_only_in == 1) ? "checked" : "");

	tpl_addVar(vars, TPLADD, "LGONLYINAIOONLYCHECKED", (account->cacheex.lg_only_in_aio_only == 1) ? "checked" : "");

	cacheex_filter_rdlock();
	value = mk_t_ftab(&account->cacheex.lg_only_in_tab);
	cacheex_filter_unlock();
	tpl_addVar(vars, TPLADD, "LGONLYINTAB", value);
	free_mk_t(value);

	cacheex_filter_rdlock();
	value = mk_t_caidvaluetab(&account->cacheex.cacheex_nopushafter_tab);
	cacheex_filter_unlock();
	tpl_addVar(vars, TPLADD, "CACHEEXNOPUSHAFTER", value);
	free_mk_t(value);
#endif
	tpl_addVar(vars, TPLADD, "NWTCHECKED", (account->no_wait_time == 1) ? "checked" : "");
	tpl_addVar(vars, TPLADD, "DISABLECRCCEX4USER", (account->disablecrccacheex == 1) ? "checked" : "");
	value = mk_t_ftab(&account->disablecrccacheex_only_for);
	tpl_addVar(vars, TPLADD, "IGNCRCCEX4USERONLYFOR", value);
	free_mk_t(value);

#endif

#ifdef CW_CYCLE_CHECK
	tpl_addVar(vars, TPLADD, "USERCWCYCLEDISABLE", (account->cwc_disable == 1) ? "checked" : "");
#endif

	//Keepalive
	if(!apicall)
	{
		if(account->ncd_keepalive)
			{ tpl_addVar(vars, TPLADD, "KEEPALIVE", "checked"); }
	}
	else
	{
		tpl_printf(vars, TPLADD, "KEEPALIVEVALUE", "%d", account->ncd_keepalive);
	}

#ifdef CS_ANTICASC
	tpl_printf(vars, TPLADD, "AC_USERS", "%d", account->ac_users);
	tpl_printf(vars, TPLADD, "CFGNUMUSERS", "%d", cfg.ac_users);
	if(!apicall)
	{
		tpl_printf(vars, TPLADD, "TMP", "PENALTY%d", account->ac_penalty);
		tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
		char *tmp = NULL;
		switch(cfg.ac_penalty)
		{
		case 0:
			tmp = "(0) Only write to log";
			break;
		case 1:
			tmp = "(1) NULL CW";
			break;
		case 2:
			tmp = "(2) Ban";
			break;
		case 3:
			tmp = "(3) Real CW delayed";
			break;
		}
		tpl_addVar(vars, TPLADD, "CFGPENALTY", tmp);
	}
	else
	{
		tpl_printf(vars, TPLADD, "PENALTYVALUE", "%d", account->ac_penalty);
	}
	tpl_printf(vars, TPLADD, "ACOSC_MAX_ECMS_PER_MINUTE", "%d", account->acosc_max_ecms_per_minute);
	tpl_printf(vars, TPLADD, "ACOSC_MAX_ACTIVE_SIDS", "%d", account->acosc_max_active_sids);
	tpl_printf(vars, TPLADD, "CFG_ACOSC_MAX_ECMS_PER_MINUTE", "%d", cfg.acosc_max_ecms_per_minute);
	tpl_printf(vars, TPLADD, "CFG_ACOSC_MAX_ACTIVE_SIDS", "%d", cfg.acosc_max_active_sids);
	tpl_printf(vars, TPLADD, "ACOSC_ZAP_LIMIT", "%d", account->acosc_zap_limit);
	tpl_printf(vars, TPLADD, "CFG_ACOSC_ZAP_LIMIT", "%d", cfg.acosc_zap_limit);
	if(!apicall)
	{
		tpl_printf(vars, TPLADD, "TMP", "ACOSC_PENALTY%d", account->acosc_penalty);
		tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
		char *tmp = NULL;
		switch(cfg.acosc_penalty)
		{
			case -1:
				tmp = "(-1) Use Global Value";
				break;
			case 0:
				tmp = "(0) Only write to log";
				break;
			case 1:
				tmp = "(1) NULL CW";
				break;
			case 2:
				tmp = "(2) Ban";
				break;
			case 3:
				tmp = "(3) CW delayed";
				break;
			case 4:
				tmp = "(4) Hidecards";
				break;
		}
		tpl_addVar(vars, TPLADD, "CFG_ACOSC_PENALTY", tmp);
	} else
	{
		tpl_printf(vars, TPLADD, "ACOSC_PENALTYVALUE", "%d", account->acosc_penalty);
	}

	tpl_printf(vars, TPLADD, "ACOSC_PENALTY_DURATION", "%d", account->acosc_penalty_duration);
	tpl_printf(vars, TPLADD, "CFG_ACOSC_PENALTY_DURATION", "%d", cfg.acosc_penalty_duration);
	tpl_printf(vars, TPLADD, "ACOSC_DELAY", "%d", account->acosc_delay);
	tpl_printf(vars, TPLADD, "CFG_ACOSC_DELAY", "%d", cfg.acosc_delay);
#endif

#ifdef MODULE_CCCAM
	tpl_printf(vars, TPLADD, "CCCMAXHOPS", "%d", account->cccmaxhops);
	tpl_printf(vars, TPLADD, "CCCRESHARE", "%d", account->cccreshare);
	tpl_printf(vars, TPLADD, "RESHARE",    "%d", cfg.cc_reshare);

	//CCcam Ignore Reshare
	tpl_printf(vars, TPLADD, "CCCIGNORERESHARE", "%d", account->cccignorereshare);
	tpl_printf(vars, TPLADD, "TMP", "CCCIGNRSHRSELECTED%d", account->cccignorereshare);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");
	tpl_addVar(vars, TPLADD, "CFGIGNORERESHARE",
			   cfg.cc_ignore_reshare == 0 ?
			   "0 - use reshare level of Server" : "1 - use reshare level of Reader or User");

	//CCcam Stealth Mode
	tpl_printf(vars, TPLADD, "CCCSTEALTH", "%d", account->cccstealth);
	tpl_printf(vars, TPLADD, "TMP", "CCCSTEALTHSELECTED%d", account->cccstealth);
	tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMP"), "selected");

	tpl_addVar(vars, TPLADD, "STEALTH", cfg.cc_stealth ? "enable" : "disable");
#endif
	// Connect on init (newcamd)
	tpl_addVar(vars, TPLADD, "CONNECTONINITCHECKED", (cfg.cccam_cfg_inactivity == 1) ? "checked" : "");

	//Failban
	tpl_printf(vars, TPLADD, "FAILBAN", "%d", account->failban);

	if(!apicall)
		{ return tpl_getTpl(vars, "USEREDIT"); }
	else
		{ return tpl_getTpl(vars, "APIUSEREDIT"); }
}

static void webif_add_client_proto(struct templatevars *vars, struct s_client *cl, const char *proto, int8_t apicall)
{
	tpl_addVar(vars, TPLADDONCE, "CLIENTPROTO", "");
	tpl_addVar(vars, TPLADDONCE, "CLIENTPROTOSORT", "");
	tpl_addVar(vars, TPLADDONCE, "CLIENTPROTOTITLE", "");
	tpl_addVar(vars, TPLADDONCE, "PROTOICON", "");
	if(!cl) { return; }
	const char *picon_proto = proto;
#ifdef CS_CACHEEX_AIO
	char base_proto[32];
	const char *aio_suffix = strstr(proto, " (cx-aio)");
	if(aio_suffix)
	{
		size_t base_len = (size_t)(aio_suffix - proto);
		if(base_len >= sizeof(base_proto))
			{ base_len = sizeof(base_proto) - 1; }
		memcpy(base_proto, proto, base_len);
		base_proto[base_len] = '\0';
		picon_proto = base_proto;
	}
#endif
#ifdef MODULE_NEWCAMD
	if(streq(proto, "newcamd") && cl->typ == 'c')
	{
		tpl_printf(vars, TPLADD, "CLIENTPROTO", "%s (%s)", (char *)proto, newcamd_get_client_name(cl->ncd_client_id));
		tpl_printf(vars, TPLADD, "CLIENTPROTOSORT", "%s (%s)", (char *)proto, newcamd_get_client_name(cl->ncd_client_id));
		if(cfg.http_showpicons )
		{
			char picon_name[64];
			snprintf(picon_name, sizeof(picon_name) / sizeof(char) - 1, "%s_%s", (char *)proto, newcamd_get_client_name(cl->ncd_client_id));
			if(picon_exists(picon_name))
			{
				if (!apicall)
				{
					tpl_addVar(vars, TPLADD, "NCMDA", (char *)proto);
					tpl_addVar(vars, TPLADD, "NCMDB", (char *)newcamd_get_client_name(cl->ncd_client_id));
					tpl_addVar(vars, TPLADD, "CLIENTPROTO", tpl_getTpl(vars, "PROTONEWCAMDPIC"));
				}
				else
				{
					tpl_printf(vars, TPLADDONCE, "PROTOICON", "%s_%s",(char *)proto, (char *)newcamd_get_client_name(cl->ncd_client_id));
				}
			}
			else
			{
				tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "missing icon: IC_%s_%s.tpl", (char *)proto, newcamd_get_client_name(cl->ncd_client_id));
			}
		}
		return;
	}
#endif
#ifdef MODULE_CCCAM
	if(strncmp(proto, "cccam", 5) == 0)
	{
		struct cc_data *cc = cl->cc;
		if(cc && *cc->remote_version && *cc->remote_build)
		{
			char mcs_ver[9];
			memset(mcs_ver, 0, sizeof(mcs_ver));
			mcs_ver[0] = 0x30; // version 0
			uint8_t nbx_ver = 0;

			if(cc->multics_mode > 1 && (cc->multics_version[0] | (cc->multics_version[1] << 8)))
			{
				snprintf(mcs_ver, sizeof(mcs_ver), "%d", cc->multics_version[0] | (cc->multics_version[1] << 8));
			}
			else if(cc->newbox_mode > 1 && (cc->newbox_version[0] | (cc->newbox_version[1] << 8)))
			{
				nbx_ver = cc->newbox_version[0] | (cc->newbox_version[1] << 8);
			}

			const char *enc_ver = webif_encode_value(vars, cc->remote_version, apicall);
			const char *enc_bld = webif_encode_value(vars, cc->remote_build, apicall);
			tpl_printf(vars, TPLADD, "CLIENTPROTO", "%s (%s-%s)", proto, enc_ver, enc_bld);
			tpl_printf(vars, TPLADD, "CLIENTPROTOSORT", "%s (%s-%s)", proto, enc_ver, enc_bld);
			if(cc->multics_mode == 2)
			{
				tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "Multics, revision r%s", mcs_ver);
			}
			else if(cc->multics_mode == 3)
			{
				tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "Multics Hellboy, revision r%s", mcs_ver);
			}
			else if(cc->newbox_mode == 2)
			{
				tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "Newbox, revision r%d", nbx_ver);
			}
			else
			{
#endif
#if defined(MODULE_CCCAM) && defined(CS_CACHEEX_AIO)
				if(cl->reader && cl->reader->cacheex.feature_bitfield)
				{
					if(cl->reader->cacheex.feature_bitfield & 32)
					{
						tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "%s [cx-aio %s]",
							(cc->extended_mode ? webif_encode_value(vars, cc->remote_ncam, apicall) : ""),
							webif_encode_value(vars, cl->reader->cacheex.aio_version, apicall));
					}
					else if(cl->reader->cacheex.feature_bitfield)
					{
						tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "%s [cx-aio < 9.2.3]",
							(cc->extended_mode ? webif_encode_value(vars, cc->remote_ncam, apicall) : ""));
					}
				}
				else if(cl->account && cl->account->cacheex.feature_bitfield)
				{
					if(cl->account->cacheex.feature_bitfield & 32)
					{
						tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "%s [cx-aio %s]",
							(cc->extended_mode ? webif_encode_value(vars, cc->remote_ncam, apicall) : ""),
							webif_encode_value(vars, cl->account->cacheex.aio_version, apicall));
					}
					else if(cl->account->cacheex.feature_bitfield)
					{
						tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "%s [cx-aio < 9.2.3]",
							(cc->extended_mode ? webif_encode_value(vars, cc->remote_ncam, apicall) : ""));
					}
				}
				else
				{
#endif
#ifdef MODULE_CCCAM
					tpl_addVar(vars, TPLADD, "CLIENTPROTOTITLE", cc->extended_mode ? webif_encode_value(vars, cc->remote_ncam, apicall) : "");
#endif
#if defined(MODULE_CCCAM) && defined(CS_CACHEEX_AIO)
				}
#endif
#ifdef MODULE_CCCAM
			}

			if(cfg.http_showpicons)
			{
				char picon_name[64];
				if(cc->multics_mode > 1)
				{
					snprintf(picon_name, sizeof(picon_name) / sizeof(char) - 1, "%s_r_%s", proto, mcs_ver);
					if(picon_exists(picon_name))
					{
						if(!apicall)
						{
							tpl_addVar(vars, TPLADD, "CCA", (char *)proto);
							tpl_addVar(vars, TPLADD, "CCB", "r");
							tpl_printf(vars, TPLADD, "CCC", "%s", mcs_ver);
							tpl_addVar(vars, TPLADD, "CCD", "");
							tpl_addVar(vars, TPLADD, "CLIENTPROTO", tpl_getTpl(vars, "PROTOCCCAMPIC"));
						}
						else
						{
							tpl_printf(vars, TPLADDONCE, "PROTOICON", "%s_r_%s", proto, mcs_ver);
						}
					}
					else
					{
						tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "Multics, revision r%s missing icon: IC_%s_r_%s.tpl",
							mcs_ver, proto, mcs_ver);
					}
				}
				else if(cc->newbox_mode == 2)
				{
					snprintf(picon_name, sizeof(picon_name) / sizeof(char) - 1, "%s_r_%d", (char *)proto, nbx_ver);
					if(picon_exists(picon_name))
					{
						if(!apicall)
						{
							tpl_addVar(vars, TPLADD, "CCA", (char *)picon_proto);
							tpl_addVar(vars, TPLADD, "CCB", "r");
							tpl_printf(vars, TPLADD, "CCC", "%d", nbx_ver);
							tpl_addVar(vars, TPLADD, "CCD", "");
							tpl_addVar(vars, TPLADD, "CLIENTPROTO", tpl_getTpl(vars, "PROTOCCCAMPIC"));
						}
						else
						{
							tpl_printf(vars, TPLADDONCE, "PROTOICON", "%s_r_%d",(char *)proto, nbx_ver);
						}
					}
					else
					{
						tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "Newbox, revision r%d missing icon: IC_%s_r_%d.tpl",
							 nbx_ver, (char *)proto, nbx_ver);
					}
				}
				else
				{
					snprintf(picon_name, sizeof(picon_name), "%s_%s_%s", picon_proto, cc->remote_version, cc->remote_build);
					if(picon_exists(picon_name))
					{
						if(!apicall)
						{
							tpl_addVar(vars, TPLADD, "CCA", (char *)picon_proto);
							tpl_addVar(vars, TPLADD, "CCB", xml_encode(vars, cc->remote_version));
							tpl_addVar(vars, TPLADD, "CCC", xml_encode(vars, cc->remote_build));
#if defined(MODULE_CCCAM) && defined(CS_CACHEEX_AIO)
							if(cl->reader && cl->reader->cacheex.feature_bitfield)
							{
								if(cl->reader->cacheex.feature_bitfield & 32)
								{
									tpl_printf(vars, TPLADD, "CCD", "%s [cx-aio %s]",
											(cc->extended_mode ? xml_encode(vars, cc->remote_ncam) : ""),
											xml_encode(vars, cl->reader->cacheex.aio_version));
								}
								else if(cl->reader->cacheex.feature_bitfield)
								{
									tpl_printf(vars, TPLADD, "CCD", "%s [cx-aio < 9.2.3]",
											(cc->extended_mode ? xml_encode(vars, cc->remote_ncam) : ""));

								}
							}
							else if(cl->account && cl->account->cacheex.feature_bitfield)
							{
								if(cl->account->cacheex.feature_bitfield & 32)
								{
									tpl_printf(vars, TPLADD, "CCD", "%s [cx-aio %s]",
											(cc->extended_mode ? xml_encode(vars, cc->remote_ncam) : ""),
											xml_encode(vars, cl->account->cacheex.aio_version));
								}
								else if(cl->account->cacheex.feature_bitfield)
								{
									tpl_printf(vars, TPLADD, "CCD", "%s [cx-aio < 9.2.3]",
											(cc->extended_mode ? xml_encode(vars, cc->remote_ncam) : ""));
								}
							}
							else
							{
#endif
								tpl_addVar(vars, TPLADD, "CCD", cc->extended_mode ? xml_encode(vars, cc->remote_ncam) : "");
#if defined(MODULE_CCCAM) && defined(CS_CACHEEX_AIO)
							}
#endif
							tpl_addVar(vars, TPLADD, "CLIENTPROTO", tpl_getTpl(vars, "PROTOCCCAMPIC"));
						}
						else
						{
							tpl_printf(vars, TPLADDONCE, "PROTOICON", "%s_%s_%s", (char *)picon_proto, enc_ver, enc_bld);
						}
					}
					else
					{
#endif
#if defined(MODULE_CCCAM) && defined(CS_CACHEEX_AIO)
						if(cl->reader && cl->reader->cacheex.feature_bitfield)
						{
							if(cl->reader->cacheex.feature_bitfield & 32)
							{
								tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "%s [cx-aio %s] missing icon: IC_%s_%s_%s.tpl",
										(cc->extended_mode ? webif_encode_value(vars, cc->remote_ncam, apicall) : ""),
										webif_encode_value(vars, cl->reader->cacheex.aio_version, apicall), picon_proto, enc_ver, enc_bld);
							}
							else if(cl->reader->cacheex.feature_bitfield)
							{
								tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "%s [cx-aio < 9.2.3] missing icon: IC_%s_%s_%s.tpl",
										(cc->extended_mode ? webif_encode_value(vars, cc->remote_ncam, apicall) : ""), picon_proto, enc_ver, enc_bld);
							}
						}
						else if(cl->account && cl->account->cacheex.feature_bitfield)
						{
							if(cl->account->cacheex.feature_bitfield & 32)
							{
								tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "%s [cx-aio %s] missing icon: IC_%s_%s_%s.tpl",
										(cc->extended_mode ? webif_encode_value(vars, cc->remote_ncam, apicall) : ""),
										webif_encode_value(vars, cl->account->cacheex.aio_version, apicall), picon_proto, enc_ver, enc_bld);
							}
							else if(cl->account->cacheex.feature_bitfield)
							{
								tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "%s [cx-aio < 9.2.3] missing icon: IC_%s_%s_%s.tpl",
										(cc->extended_mode ? webif_encode_value(vars, cc->remote_ncam, apicall) : ""), picon_proto, enc_ver, enc_bld);
							}
						}
						else
						{
#endif
#ifdef MODULE_CCCAM
						tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "%s missing icon: IC_%s_%s_%s.tpl",
								cc->extended_mode ? webif_encode_value(vars, cc->remote_ncam, apicall) : "", picon_proto, enc_ver, enc_bld);
#if defined(MODULE_CCCAM) && defined(CS_CACHEEX_AIO)
						}
#endif
					}
				}
			}
		}
		return;
	}
#endif

#if defined(CS_CACHEEX_AIO) && (defined(MODULE_CAMD35) || defined(MODULE_CAMD35_TCP))
	if(strncmp(proto, "cs3", 3) == 0)
	{
		tpl_addVar(vars, TPLADDONCE, "CLIENTPROTO", (char *)proto);
		tpl_addVar(vars, TPLADDONCE, "CLIENTPROTOSORT", (char *)proto);
		tpl_addVar(vars, TPLADD, "CLIENTPROTOTITLE", "");

		char aiover[32];
		aiover[0] = '\0';

		if(cl->account && cl->cacheex_aio_checked)
		{
			if(cl->account->cacheex.feature_bitfield & 32)
			{
				snprintf(aiover, sizeof(aiover), "%s", cl->account->cacheex.aio_version);
				tpl_addVar(vars, TPLADD, "CLIENTPROTOTITLE", webif_encode_value(vars, aiover, apicall));
			}
			else if(cl->account->cacheex.feature_bitfield)
			{
				snprintf(aiover, sizeof(aiover), "< 9.2.3");
				tpl_addVar(vars, TPLADD, "CLIENTPROTOTITLE", webif_encode_value(vars, "[cx-aio < 9.2.3]", apicall));
			}
		}

		if(cl->reader && cl->cacheex_aio_checked)
		{
			if(cl->reader->cacheex.feature_bitfield & 32)
			{
				snprintf(aiover, sizeof(aiover), "%s", cl->reader->cacheex.aio_version);
				tpl_addVar(vars, TPLADD, "CLIENTPROTOTITLE", webif_encode_value(vars, aiover, apicall));
			}
			else if(cl->reader->cacheex.feature_bitfield)
			{
				snprintf(aiover, sizeof(aiover), "< 9.2.3");
				tpl_addVar(vars, TPLADD, "CLIENTPROTOTITLE", webif_encode_value(vars, "[cx-aio < 9.2.3]", apicall));
			}
		}

		if(cfg.http_showpicons)
		{
			tpl_addVar(vars, TPLADDONCE, "CLIENTPROTO", (char *)proto);

			char picon_name[64];
			snprintf(picon_name, sizeof(picon_name), "%s", picon_proto);
			if(picon_exists(picon_name))
			{
				if (!apicall)
				{
					tpl_addVar(vars, TPLADD, "CAMD3A", (char *)picon_proto);
					if(aiover[0] == '\0')
						tpl_addVar(vars, TPLADD, "AIOVER", "");
					else
						tpl_printf(vars, TPLADD, "AIOVER", "[cx-aio %s]", xml_encode(vars, aiover));

					tpl_addVar(vars, TPLADD, "CLIENTPROTO", tpl_getTpl(vars, "PROTOCAMD3AIOPIC"));
				}
				else
				{
					tpl_printf(vars, TPLADDONCE, "PROTOICON", "%s",(char *)picon_proto);
				}
			}
			else
			{
				if(cl->account && cl->cacheex_aio_checked)
				{
					if(cl->account->cacheex.feature_bitfield & 32)
						tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "missing icon: IC_%s.tpl [cx-aio %s]", picon_proto, webif_encode_value(vars, cl->account->cacheex.aio_version, apicall));
					else if(cl->account->cacheex.feature_bitfield)
						tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "missing icon: IC_%s.tpl [cx-aio < 9.2.3]", picon_proto);
					else
						tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "missing icon: IC_%s.tpl", picon_proto);
				}

				if(cl->reader && cl->cacheex_aio_checked)
				{
					if(cl->reader->cacheex.feature_bitfield & 32)
						tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "missing icon: IC_%s.tpl [cx-aio %s]", picon_proto, webif_encode_value(vars, cl->reader->cacheex.aio_version, apicall));
					else if(cl->reader->cacheex.feature_bitfield)
						tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "missing icon: IC_%s.tpl [cx-aio < 9.2.3]", picon_proto);
					else
						tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "missing icon: IC_%s.tpl", picon_proto);
				}
			}
		}
		return;
	}
#endif

#ifdef HAVE_DVBAPI
	if(streq(proto, "dvbapi") && cl->typ == 'c' && strcmp(dvbapi_get_client_name(), ""))
	{
		const char *enc_dvbname = webif_encode_value(vars, dvbapi_get_client_name(), apicall);
		if (!apicall)
			tpl_printf(vars, TPLADD, "CLIENTPROTO", "<A HREF=\"#\" CLASS=\"tooltip\">%s<SPAN>client: %s<BR>protocol version: %d</SPAN></A>", proto, enc_dvbname, dvbapi_get_client_proto_version());
		else
			tpl_printf(vars, TPLADD, "CLIENTPROTO", "%s (client: %s, protocol version: %d)", proto, enc_dvbname, dvbapi_get_client_proto_version());
		tpl_printf(vars, TPLADD, "CLIENTPROTOSORT", "%s", proto);
		return;
	}
#endif
	tpl_addVar(vars, TPLADDONCE, "CLIENTPROTO", (char *)proto);
	tpl_addVar(vars, TPLADDONCE, "CLIENTPROTOSORT", (char *)proto);
	if(cfg.http_showpicons)
	{
		char picon_name[64];
		snprintf(picon_name, sizeof(picon_name), "%s", picon_proto);
		if(picon_exists(picon_name))
		{
			if (!apicall)
			{
				tpl_addVar(vars, TPLADD, "OTHER", (char *)picon_proto);
				tpl_addVar(vars, TPLADD, "CLIENTPROTO", tpl_getTpl(vars, "PROTOOTHERPIC"));
			}
			else
			{
				tpl_printf(vars, TPLADDONCE, "PROTOICON", "%s",(char *)picon_proto);
			}
		}
		else
		{
			tpl_printf(vars, TPLADD, "CLIENTPROTOTITLE", "missing icon: IC_%s.tpl", picon_proto);
		}
	}
}

static void kill_account_thread(struct s_auth *account)
{
	struct s_client *cl;
	cs_readlock(__func__, &clientlist_lock);
	for(cl = first_client->next; cl ; cl = cl->next)
	{
		if(cl->account == account)
		{
			cl->aureader_list = NULL;
			cl->account = first_client->account;
			if(get_module(cl)->type & MOD_CONN_NET)
			{
				kill_thread(cl);
			}
		}
	}
	cs_readunlock(__func__, &clientlist_lock);
}

static char *send_ncam_user_config(struct templatevars *vars, struct uriparams *params, int32_t apicall)
{
	struct s_auth *account;
	struct s_client *cl;
	char *user = getParam(params, "user");
	int32_t found = 0;
	uint8_t md5tmp[MD5_DIGEST_LENGTH];

	if(!apicall)
	{
		setActiveMenu(vars, MNU_USERS);
	}
	if(strcmp(getParam(params, "action"), "reinit") == 0)
	{
		if(!cfg.http_readonly)
			{ refresh_ncam(REFR_ACCOUNTS); }
	}
	if(strcmp(getParam(params, "action"), "delete") == 0)
	{
		if(cfg.http_readonly)
		{
			tpl_addMsg(vars, "WebIf is in readonly mode. No deletion will be made!");
		}
		else
		{
			struct s_auth *account_prev = NULL;

			for(account = cfg.account; (account); account = account->next)
			{
				if(strcmp(account->usr, user) == 0)
				{
					if(account_prev == NULL)
						{ cfg.account = account->next; }
					else
						{ account_prev->next = account->next; }
					account->next = NULL;
					kill_account_thread(account);
					init_free_userdb(account);
					found = 1;
					break;
				}
				account_prev = account;
			}
			if(found > 0)
			{
				if(write_userdb() != 0) { tpl_addMsg(vars, "Write Config failed!"); }
			}
			else { tpl_addMsg(vars, "Sorry but the specified user doesn't exist. No deletion will be made!"); }
		}
	}

	if((strcmp(getParam(params, "action"), "disable") == 0) || (strcmp(getParam(params, "action"), "enable") == 0))
	{
		if(cfg.http_readonly)
		{
			tpl_addMsg(vars, "WebIf is in readonly mode. Enabling or disabling users is not possible!");
		}
		else
		{
			account = get_account_by_name(getParam(params, "user"));
			if(account)
			{
				if(strcmp(getParam(params, "action"), "disable") == 0)
				{
					account->disabled = 1;
					kill_account_thread(account);
				}
				else
					{ account->disabled = 0; }
				if(write_userdb() != 0) { tpl_addMsg(vars, "Write Config failed!"); }
			}
			else
			{
				tpl_addMsg(vars, "Sorry but the specified user doesn't exist. No deletion will be made!");
			}
		}
	}

	if(strcmp(getParam(params, "action"), "resetstats") == 0 && !webif_deny_readonly(vars))
	{
		account = get_account_by_name(getParam(params, "user"));
		if(account) { clear_account_stats(account); }
	}

	if(strcmp(getParam(params, "action"), "resetuserstats") == 0 && !webif_deny_readonly(vars))
	{
		clear_info_clients_stats();
	}

	if(strcmp(getParam(params, "action"), "resetreaderstats") == 0 && !webif_deny_readonly(vars))
	{
		clear_info_readers_stats();
	}

	if(strcmp(getParam(params, "action"), "resetalluserstats") == 0 && !webif_deny_readonly(vars))
	{
		clear_all_account_stats();
	}

	if((strcmp(getParam(params, "part"), "adduser") == 0) && (!cfg.http_readonly))
	{
		tpl_addVar(vars, TPLAPPEND, "NEWUSERFORM", tpl_getTpl(vars, "ADDNEWUSER"));
	}

	/* List accounts*/
	char *status, *expired, *classname, *lastchan;
	time_t now = time((time_t *)0);
	int32_t isec = 0, chsec = 0;

	char *filter = NULL;
	int32_t clientcount = 0;
	if(apicall)
	{
		filter = getParam(params, "label");
	}
	int8_t grp_set = 0;
	int8_t expdate_set = 0;
	int32_t total_users = 0;
	int32_t disabled_users = 0;
	int32_t expired_users = 0;
	int32_t expired_or_disabled_users = 0;
	int32_t connected_users = 0;
	int32_t online_users = 0;
	int8_t isactive;
	int32_t casc_users = 0;
	int32_t casc_users2 = 0;
	int32_t n_request = 0;
	int existing_insert = 0;

	for(account = cfg.account; (account); account = account->next)
	{
		if(account->expirationdate){
			expdate_set = 1;
		}

		if(account->next){
			if(account->grp != account->next->grp){
				grp_set = 1;
			}
		}
		if(expdate_set && grp_set)
		break;
	}

	for(account = cfg.account; (account); account = account->next)
	{
		//clear for next client
		total_users++;

		status = "offline";
		classname = "offline";
		isec = 0;
		chsec = 0;

		//reset caid/srevid template variables
		tpl_addVar(vars, TPLADD, "CLIENTCAID", "");
		tpl_addVar(vars, TPLADD, "CLIENTPROVID", "");
		tpl_addVar(vars, TPLADD, "CLIENTSRVID", "");
		tpl_addVar(vars, TPLADD, "LASTCHANNEL", "");
		tpl_addVar(vars, TPLADD, "LASTCHANNELSORT", "");
		tpl_addVar(vars, TPLADD, "USERMD5", "");
		tpl_addVar(vars, TPLADD, "CWLASTRESPONSET", "");
		tpl_addVar(vars, TPLADD, "CWLASTRESPONSETMS", "");
		tpl_addVar(vars, TPLADD, "CLIENTIP", "");
		tpl_addVar(vars, TPLADD, "CLIENTPORT", "");
		tpl_addVar(vars, TPLADD, "LASTCHANNELTITLE", "");
		tpl_addVar(vars, TPLADD, "LASTCHANNELSORT", "");
		tpl_addVar(vars, TPLADD, "CLIENTTIMEONCHANNELAPI", "");
		tpl_addVar(vars, TPLADD, "CLIENTTIMEONCHANNEL", "");
		tpl_addVar(vars, TPLADD, "CLIENTTIMETOSLEEP", "");
		tpl_addVar(vars, TPLADD, "CLIENTTIMETOSLEEPAPI", "");
		tpl_addVar(vars, TPLADD, "IDLESECS", "");
		tpl_addVar(vars, TPLADD, "UNOTIFY", "");

		if(account->expirationdate && account->expirationdate < now)
		{
			expired = " (expired)";
			classname = "expired";
			expired_users++;
		}
		else
		{
			expired = "";
		}

		if(account->disabled != 0)
		{
			expired = " (disabled)";
			classname = "disabled";
			tpl_addVar(vars, TPLADD, "SWITCHICO", "image?i=ICENA");
			tpl_addVar(vars, TPLADD, "SWITCHTITLE", "Enable");
			tpl_addVar(vars, TPLADD, "SWITCH", "enable");
			disabled_users++;
		}
		else
		{
			tpl_addVar(vars, TPLADD, "SWITCHICO", "image?i=ICDIS");
			tpl_addVar(vars, TPLADD, "SWITCHTITLE", "Disable");
			tpl_addVar(vars, TPLADD, "SWITCH", "disable");
		}
		if((account->expirationdate && account->expirationdate < now)||account->disabled != 0)
		{
			expired_or_disabled_users++;
		}

		int32_t lastresponsetm = 0, latestactivity = 0;
		const char *proto = "";
		double cwrate = 0.0, cwrate2 = 0.0;

		//search account in active clients
		isactive = 0;
		int16_t nrclients = 0;
		struct s_client *latestclient = NULL;
		cs_readlock(__func__, &clientlist_lock);
		for(cl = first_client->next; cl ; cl = cl->next)
		{
			if(cl->account && !strcmp(cl->account->usr, account->usr))
			{
				if(cl->lastecm > latestactivity || cl->login > latestactivity)
				{
					if(cl->lastecm > cl->login) { latestactivity = cl->lastecm; }
					else { latestactivity = cl->login; }
					latestclient = cl;
				}
				nrclients++;
			}
		}
		if(account->cwfound + account->cwnot + account->cwcache > 0)
		{
			cwrate = now - account->firstlogin;
			cwrate /= (account->cwfound + account->cwnot + account->cwcache);
		}

		casc_users = 0;
		casc_users2 = 0;
		int8_t conn = 0;
		if(latestclient != NULL)
		{
			char channame[CS_SERVICENAME_SIZE];
			status = (!apicall) ? "<B>connected</B>" : "connected";
			if(account->expirationdate && account->expirationdate < now) { classname = "expired"; }
			else { classname = "connected";conn = 1; }

			proto = client_get_proto(latestclient);
			int clientcaid = latestclient->last_caid;
			int clientsrvid = latestclient->last_srvid;
			int clientprovid = latestclient->last_provid;
			tpl_printf(vars, TPLADD, "CLIENTCAID", "%04X", clientcaid);
			tpl_printf(vars, TPLADD, "CLIENTPROVID", "%06X", clientprovid);
			tpl_printf(vars, TPLADD, "CLIENTSRVID", "%04X", clientsrvid);

			if(clientsrvid != NO_SRVID_VALUE || clientcaid != NO_CAID_VALUE)
			{
				lastchan = (char *)webif_encode_value(vars, get_servicename(latestclient, clientsrvid, clientprovid, clientcaid, channame, sizeof(channame)), apicall);
				tpl_addVar(vars, TPLADD, "LASTCHANNELSORT", lastchan);
			}
			else
			{
				lastchan = "";
				tpl_addVar(vars, TPLADD, "LASTCHANNELSORT", "~~~~~");
			}

			tpl_addVar(vars, TPLADDONCE, "LASTCHANNEL", lastchan);
			tpl_addVar(vars, TPLADD, "LASTCHANNELTITLE", lastchan);

			if(cfg.http_showpicons )
			{
				char picon_name[128];
				char picon_channame[128];
				int8_t picon_ok = 0;

				get_picon_servicename_or_null(latestclient, clientsrvid, clientprovid, clientcaid, picon_channame, sizeof(picon_channame));
				if(picon_channame[0])
				{
					snprintf(picon_name, sizeof(picon_name) / sizeof(char), "%s", picon_channame);
					picon_ok = picon_exists(picon_name);

					if(!picon_ok && picon_servicename_remve_hd(picon_channame, sizeof(picon_channame)))
					{
						snprintf(picon_name, sizeof(picon_name) / sizeof(char), "%s", picon_channame);
						picon_ok = picon_exists(picon_name);
					}
				}
				if(!picon_ok)
				{
					snprintf(picon_name, sizeof(picon_name) / sizeof(char), "%04X_%06X_%04X", clientcaid, clientprovid, clientsrvid);
					picon_ok = picon_exists(picon_name);
				}
				if(!picon_ok)
				{
					snprintf(picon_name, sizeof(picon_name) / sizeof(char), "%04X_%04X", clientcaid, clientsrvid);
					picon_ok = picon_exists(picon_name);
				}
				if(!picon_ok)
				{
					snprintf(picon_name, sizeof(picon_name) / sizeof(char), "0000_%04X", clientsrvid);
					picon_ok = picon_exists(picon_name);
				}
				if(picon_ok)
				{
					tpl_addVar(vars, TPLADDONCE, "LCA", picon_name);
					tpl_addVar(vars, TPLADDONCE, "LCB", lastchan);
					if(!apicall)
					{
						tpl_addVar(vars, TPLADDONCE, "LASTCHANNEL", tpl_getTpl(vars, "USERCONFIGLASTCHANEL"));
					}
				}
				else
				{
					tpl_printf(vars, TPLADD, "LASTCHANNELTITLE", "missing icon: IC_%s.tpl", picon_name);
				}
			}

			lastresponsetm = latestclient->cwlastresptime;
			if(latestclient != NULL)
			{
				connected_users += 1;
				if(IP_ISSET(latestclient->ip))
					{ tpl_addVar(vars, TPLADD, "CLIENTIP", cs_inet_ntoa(latestclient->ip)); }
				else if(latestclient->login > latestclient->logout)
					{ tpl_addVar(vars, TPLADD, "CLIENTIP", "camd.socket"); }
				else
					{ tpl_addVar(vars, TPLADD, "CLIENTIP", ""); }
				if(isactive > 0 || conn > 0)
				{
					tpl_printf(vars, TPLADD, "CLIENTPORT", "%d", latestclient->port);
				}
				//tpl_addVar(vars, TPLADD, "CLIENTPORT", cs_inet_ntoa(latestclient->port));
			}
			else
			{
				tpl_addVar(vars, TPLADD, "CLIENTIP", "0.0.0.0");
				tpl_addVar(vars, TPLADD, "CLIENTPORT", "0");
			}
			connected_users++;
			casc_users = ll_count(latestclient->cascadeusers);
			LL_ITER it = ll_iter_create(latestclient->cascadeusers);
			struct s_cascadeuser *cu;
			while((cu = ll_iter_next(&it)))
			{
				if(cu->cwrate > 0)
					{ casc_users2++; }
			}
			if(latestactivity > 0)
			{
				isec = now - latestactivity;
				chsec = latestclient->lastswitch ? now - latestclient->lastswitch : 0;
				if(isec < cfg.hideclient_to)
				{
					isactive = 1;
					status = (!apicall) ? "<B>online</B>" : "online";
					if(account->expirationdate && account->expirationdate < now) { classname = "expired"; }
					else { classname = "online"; }
					if(latestclient->cwfound + latestclient->cwnot + latestclient->cwcache > 0)
					{
						cwrate2 = now - latestclient->login;
						cwrate2 /= (latestclient->cwfound + latestclient->cwnot + latestclient->cwcache);
						tpl_printf(vars, TPLADDONCE, "CWRATE2", " (%.2f)", cwrate2);
						online_users++;
					}
				}
			}
		}

		n_request = 0;
		if(latestclient != NULL){
			n_request = latestclient->n_request[0];
		}
		cs_readunlock(__func__, &clientlist_lock);

		tpl_addVar(vars, TPLADD, "EXPIREVIEW", expdate_set ? "" : "exp");
		tpl_addVar(vars, TPLADD, "GRPVIEW", grp_set ? "" : "grp");
#ifdef CS_ANTICASC
		tpl_addVar(vars, TPLADD, "ANTICASCVIEW", cfg.ac_enabled ? "" : "acas");
#endif
		tpl_printf(vars, TPLADD, "CWOK", PRINTF_LOCAL_D, account->cwfound);
		tpl_printf(vars, TPLADD, "CWNOK", PRINTF_LOCAL_D, account->cwnot);
		tpl_printf(vars, TPLADD, "CWIGN", PRINTF_LOCAL_D, account->cwignored);
		tpl_printf(vars, TPLADD, "CWTOUT", PRINTF_LOCAL_D, account->cwtout);
#ifdef CW_CYCLE_CHECK
		tpl_addVar(vars, TPLADD, "CWCCYCVIEW", cfg.cwcycle_check_enable ? "" : "cwc");
		tpl_printf(vars, TPLADD, "CWCYCLECHECKED", "%d", account->cwcycledchecked);
		tpl_printf(vars, TPLADD, "CWCYCLEOK", "%d", account->cwcycledok);
		tpl_printf(vars, TPLADD, "CWCYCLENOK", "%d", account->cwcyclednok);
		tpl_printf(vars, TPLADD, "CWCYCLEIGN", "%d", account->cwcycledign);
#endif
		tpl_printf(vars, TPLADD, "CWCACHE", PRINTF_LOCAL_D, account->cwcache);
		tpl_printf(vars, TPLADD, "CWTUN", PRINTF_LOCAL_D, account->cwtun);
		tpl_printf(vars, TPLADD, "EMMOK", PRINTF_LOCAL_D, account->emmok);
		tpl_printf(vars, TPLADD, "EMMNOK", PRINTF_LOCAL_D, account->emmnok);
		tpl_printf(vars, TPLADD, "CWRATE", "%.2f", cwrate);
		tpl_printf(vars, TPLADD, "CASCUSERS", "%d", casc_users);
		tpl_printf(vars, TPLADD, "CASCUSERS2", "%d", casc_users2);
		tpl_printf(vars, TPLADD, "CASCUSERSCOMB", "%d/%d", casc_users, casc_users2);
		tpl_printf(vars, TPLADD, "N_REQUEST_MIN", "%d", n_request);

		if(isactive > 0 || conn > 0)
		{
			if(casc_users+casc_users2>0)
			{
				tpl_printf(vars, TPLADD, "CWLASTRESPONSET", "%d", lastresponsetm);
				tpl_printf(vars, TPLADD, "CWLASTRESPONSETMS", PRINTF_LOCAL_D " ms", lastresponsetm);
			}
			tpl_addVar(vars, TPLADD, "IDLESECS", sec2timeformat(vars, isec));
		}

		if(isactive > 0)
		{
			tpl_printf(vars, TPLADD, "CLIENTTIMEONCHANNELAPI", "%d", chsec);
			tpl_addVar(vars, TPLADD, "CLIENTTIMEONCHANNEL", sec2timeformat(vars, chsec));

			if(account->tosleep)
			{
				if(account->tosleep >0){
					tpl_printf(vars, TPLADD, "CLIENTTIMETOSLEEP", "Sleeping in %d minutes", account->tosleep - (chsec / 60));
				} else {
					tpl_addVar(vars, TPLADD, "CLIENTTIMETOSLEEP", "Sleeping");
				}
				tpl_printf(vars, TPLADD, "CLIENTTIMETOSLEEPAPI", "%d", account->tosleep - (chsec / 60));
			} else {
				tpl_addVar(vars, TPLADD, "CLIENTTIMETOSLEEPAPI", "undefined");
			}
		}
#ifdef CS_CACHEEX_AIO
#if defined(MODULE_CAMD35) || defined (MODULE_CAMD35_TCP)
		if(latestclient != NULL && ((latestclient->account && latestclient->account->cacheex.feature_bitfield) || latestclient->c35_extmode > 1))
#else
		if(latestclient != NULL && latestclient->account && latestclient->account->cacheex.feature_bitfield)
#endif
		{
			char new_proto[64];
			snprintf(new_proto, sizeof(new_proto), "%s (cx-aio)", proto);
			webif_add_client_proto(vars, latestclient, new_proto, apicall);
		} else {
#endif
		webif_add_client_proto(vars, latestclient, proto, apicall);
#ifdef CS_CACHEEX_AIO
		}
#endif
		tpl_addVar(vars, TPLADD, "CLASSNAME", classname);
		MD5((uint8_t *)account->usr, cs_strlen(account->usr), md5tmp);
		int z;
		tpl_addVar(vars, TPLADD, "USERMD5","id_");
		for (z = 0; z < MD5_DIGEST_LENGTH; z++)
		{
			tpl_printf(vars, TPLAPPEND, "USERMD5", "%02x", md5tmp[z]);
		}
		tpl_addVar(vars, TPLADD, "USERNAME", xml_encode(vars, account->usr));
		tpl_addVar(vars, TPLADD, "USERNAMEENC", urlencode(vars, account->usr));
			if(!existing_insert)
			{
				tpl_printf(vars, TPLADD, "EXISTING_INS", "'%s'", urlencode(vars, account->usr));
				existing_insert++;
			}
			else
			{
				tpl_printf(vars, TPLAPPEND, "EXISTING_INS", ",'%s'", urlencode(vars, account->usr));
			}

		if(account->description)
			tpl_printf(vars, TPLADD, "DESCRIPTION","%s(%s)",!apicall?"&#13;":"",xml_encode(vars, account->description));
		else
			tpl_addVar(vars, TPLADD, "DESCRIPTION", "");

		if(cfg.http_showpicons && !apicall)
			tpl_addVar(vars, TPLADD, "USERBIT", tpl_getTpl(vars, picon_exists(xml_encode(vars, account->usr)) ? "USERICON" : "USERNOICON"));
		else
			tpl_addVar(vars, TPLADD, "USERBIT", tpl_getTpl(vars, "USERLABEL"));

		char *value = mk_t_group(account->grp);
		tpl_addVar(vars, TPLADD, "GROUPS", value);
		free_mk_t(value);
		tpl_addVar(vars, TPLADD, "STATUS", status);
		tpl_addVar(vars, TPLAPPEND, "STATUS", expired);

		if(nrclients > 1)
		{
			tpl_printf(vars, TPLADD, "UNOTIFY", "%d", nrclients);
			tpl_addVar(vars, TPLADDONCE, "CLIENTCOUNTNOTIFIER", tpl_getTpl(vars, "CLIENTCOUNTNOTIFIERBIT"));
		}

		//Expirationdate
		struct tm timeinfo;
		cs_gmtime_r(&account->expirationdate, &timeinfo);
		char buf [80];
		strftime(buf, 80, "%Y-%m-%d", &timeinfo);
		if(strcmp(buf, "1970-01-01")) { tpl_addVar(vars, TPLADD, "EXPDATE", buf); }
		else { tpl_addVar(vars, TPLADD, "EXPDATE", ""); }

		// append row to table template
		if(!apicall)
			{ tpl_addVar(vars, TPLAPPEND, "USERCONFIGS", tpl_getTpl(vars, "USERCONFIGLISTBIT")); }
		else if(!filter || strcmp(filter, account->usr) == 0 || strcmp(filter, "all") == 0 || cs_strlen(filter) == 0)
		{
			if(apicall == 1){
				tpl_addVar(vars, TPLAPPEND, "APIUSERCONFIGS", tpl_getTpl(vars, "APIUSERCONFIGLISTBIT"));
			} else if (apicall == 2){
				tpl_printf(vars, TPLADD, "JSONDELIMITER", "%s", (clientcount > 0)?",":"");
				tpl_addVar(vars, TPLAPPEND, "APIUSERCONFIGS", tpl_getTpl(vars, "JSONUSERBIT"));
			}
			++clientcount;
		}
	}

	tpl_addVar(vars, TPLADD, "HTTPHIDEUSERSDISABLED", (cfg.http_hide_users_disabled == 1) ? "1" : "0"); 
	tpl_addVar(vars, TPLADD, "HTTPHIDEUSERSEXPIRED", (cfg.http_hide_users_expired == 1) ? "1" : "0"); 
	tpl_addVar(vars, TPLADD, "HTTPBLURUSERSNAME", (cfg.http_blur_users_name == 1) ? "1" : "0");
	tpl_printf(vars, TPLADD, "TOTAL_USERS", "%d", total_users);
	tpl_printf(vars, TPLADD, "TOTAL_DISABLED", "%d", disabled_users);
	tpl_printf(vars, TPLADD, "TOTAL_EXPIRED", "%d", expired_users);
	tpl_printf(vars, TPLADD, "TOTAL_ACTIVE", "%d", total_users - expired_or_disabled_users);
	tpl_printf(vars, TPLADD, "TOTAL_CONNECTED", "%d", connected_users);
	tpl_printf(vars, TPLADD, "TOTAL_ONLINE", "%d", online_users);

	//CM info
	tpl_addVar(vars, TPLADD, "DISPLAYREADERINFO", "hidden"); // no readerinfo in users
	set_ecm_info(vars);

	if(!apicall)
		{ return tpl_getTpl(vars, "USERCONFIGLIST"); }
	else
		{ return tpl_getTpl(vars, (apicall==1)?"APIUSERCONFIGLIST":"JSONUSER"); }

}

#define ENTITLEMENT_PAGE_SIZE 500

#ifdef MODULE_CCCAM
static void print_cards(struct templatevars *vars, struct uriparams *params, struct cc_card **cardarray, int32_t cardsize,
						int8_t show_global_list, struct s_reader *rdr, int32_t offset, int32_t apicall)
{
	if(cardarray)
	{
		uint8_t serbuf[8];
		int32_t i, count = 0;
		char provname[83];
		struct cc_card *card;
		int32_t cardcount = 0;
		int32_t providercount = 0;
		int32_t nodecount = 0;

		char *provider = "";

		// @todo alno: sort by click, 0=ascending, 1=descending (maybe two buttons or reverse on second click)
		if(offset < 0) { offset = 0; }
		for(i = offset; i < cardsize; ++i)
		{
			card = cardarray[i];
			if(count == ENTITLEMENT_PAGE_SIZE)
				{ break; }
			count++;

			if(!apicall)
			{
				if(show_global_list)
					{ rdr = card->origin_reader; }
				if(rdr)
					{ tpl_printf(vars, TPLADD, "HOST", "%s:%d", xml_encode(vars, rdr->device), rdr->r_port); }
				tpl_printf(vars, TPLADD, "CAID", "%04X", card->caid);
				tpl_printf(vars, TPLADD, "CARDTYPE", "%02X", card->card_type);
			}
			else
			{
				tpl_printf(vars, TPLADD, "APICARDNUMBER", "%d", cardcount);
				tpl_printf(vars, TPLADD, "APICAID", "%04X", card->caid);
				tpl_printf(vars, TPLADD, "APICARDTYPE", "%02X", card->card_type);
			}

			if(cc_UA_valid(card->hexserial))    //Add UA:
			{
				cc_UA_cccam2ncam(card->hexserial, serbuf, card->caid);
				char tmp[20];
				tpl_printf(vars, TPLAPPEND, "HOST", "<BR>\nUA_NCam:%s", cs_hexdump(0, serbuf, 8, tmp, 20));
				tpl_printf(vars, TPLAPPEND, "HOST", "<BR>\nUA_CCcam:%s", cs_hexdump(0, card->hexserial, 8, tmp, 20));
			}
			if(!apicall)
			{
				int32_t n;
				char channame[CS_SERVICENAME_SIZE];
				int8_t sidname = 0;
				LL_ITER its = ll_iter_create(card->goodsids);
				struct cc_srvid *srv;
				n = 0;
				if(strcmp(getParam(params, "button"), "Show detail list") == 0)
				{ sidname = 1; }

				tpl_addVar(vars, TPLADD, "SERVICESGOOD", "");
				while((srv = ll_iter_next(&its)))
				{
					if(sidname)
					{
						tpl_printf(vars, TPLAPPEND, "SERVICESGOOD", "%04X - %s<BR>", srv->sid, xml_encode(vars, get_servicename(cur_client(), srv->sid, 0, card->caid, channame, sizeof(channame))));
					} else {
						tpl_printf(vars, TPLAPPEND, "SERVICESGOOD", "%04X%s", srv->sid, ++n % 10 == 0 ? "<BR>\n" : " ");
					}
				}

				its = ll_iter_create(card->badsids);
				n = 0;
				tpl_addVar(vars, TPLADD, "SERVICESBAD", "");
				while((srv = ll_iter_next(&its)))
				{
					if(sidname)
					{
						tpl_printf(vars, TPLAPPEND, "SERVICESBAD", "%04X - %s<BR>", srv->sid, xml_encode(vars, get_servicename(cur_client(), srv->sid, 0, card->caid, channame, sizeof(channame))));
					} else {
						tpl_printf(vars, TPLAPPEND, "SERVICESBAD", "%04X%s", srv->sid, ++n % 10 == 0 ? "<BR>\n" : " ");
					}
				}
			}

			tpl_addVar(vars, TPLADD, "SYSTEM", get_cardsystem_desc_by_caid(card->caid));

			tpl_printf(vars, TPLADD, "SHAREID", "%08X", card->id);
			tpl_printf(vars, TPLADD, "REMOTEID", "%08X", card->remote_id);
			tpl_printf(vars, TPLADD, "UPHOPS", "%d", card->hop);
			tpl_printf(vars, TPLADD, "MAXDOWN", "%d", card->reshare);

			LL_ITER pit = ll_iter_create(card->providers);
			struct cc_provider *prov;

			providercount = 0;

			if(!apicall)
				{ tpl_addVar(vars, TPLADD, "PROVIDERS", ""); }
			else
				{ tpl_addVar(vars, TPLADD, "PROVIDERLIST", ""); }

			while((prov = ll_iter_next(&pit)))
			{
				provider = xml_encode(vars, get_provider(prov->prov, card->caid, provname, sizeof(provname)));

				if(!apicall)
				{
					if(prov->sa[0] || prov->sa[1] || prov->sa[2] || prov->sa[3])
					{
						tpl_printf(vars, TPLAPPEND, "PROVIDERS", "%s SA:%02X%02X%02X%02X<BR>\n", provider, prov->sa[0], prov->sa[1], prov->sa[2], prov->sa[3]);
					}
					else
					{
						tpl_printf(vars, TPLAPPEND, "PROVIDERS", "%s<BR>\n", provider);
					}
				}
				else
				{
					if(prov->sa[0] || prov->sa[1] || prov->sa[2] || prov->sa[3])
						{ tpl_printf(vars, TPLADD, "APIPROVIDERSA", "%02X%02X%02X%02X", prov->sa[0], prov->sa[1], prov->sa[2], prov->sa[3]); }
					else
						{ tpl_addVar(vars, TPLADD, "APIPROVIDERSA", ""); }
					tpl_printf(vars, TPLADD, "APIPROVIDERCAID", "%04X", card->caid);
					tpl_printf(vars, TPLADD, "APIPROVIDERPROVID", "%06X", prov->prov);
					tpl_printf(vars, TPLADD, "APIPROVIDERNUMBER", "%d", providercount);
					tpl_addVar(vars, TPLADD, "APIPROVIDERNAME", provider);
					tpl_addVar(vars, TPLAPPEND, "PROVIDERLIST", tpl_getTpl(vars, "APICCCAMCARDPROVIDERBIT"));

				}
				providercount++;
				tpl_printf(vars, TPLADD, "APITOTALPROVIDERS", "%d", providercount);
			}

			LL_ITER nit = ll_iter_create(card->remote_nodes);
			uint8_t *node;

			nodecount = 0;
			if(!apicall) { tpl_addVar(vars, TPLADD, "NODES", ""); }
			else { tpl_addVar(vars, TPLADD, "NODELIST", ""); }

			while((node = ll_iter_next(&nit)))
			{

				if(!apicall)
				{
					tpl_printf(vars, TPLAPPEND, "NODES", "%02X%02X%02X%02X%02X%02X%02X%02X<BR>\n",
							   node[0], node[1], node[2], node[3], node[4], node[5], node[6], node[7]);
				}
				else
				{
					tpl_printf(vars, TPLADD, "APINODE", "%02X%02X%02X%02X%02X%02X%02X%02X", node[0], node[1], node[2], node[3], node[4], node[5], node[6], node[7]);
					tpl_printf(vars, TPLADD, "APINODENUMBER", "%d", nodecount);
					tpl_addVar(vars, TPLAPPEND, "NODELIST", tpl_getTpl(vars, "APICCCAMCARDNODEBIT"));
				}
				nodecount++;
				tpl_printf(vars, TPLADD, "APITOTALNODES", "%d", nodecount);
			}

			if(!apicall)
				{ tpl_addVar(vars, TPLAPPEND, "CCCAMSTATSENTRY", tpl_getTpl(vars, "ENTITLEMENTCCCAMENTRYBIT")); }
			else
				{ tpl_addVar(vars, TPLAPPEND, "CARDLIST", tpl_getTpl(vars, "APICCCAMCARDBIT")); }

			cardcount++;
		}
		// set previous Link if needed
		if(offset >= ENTITLEMENT_PAGE_SIZE)
		{
			tpl_printf(vars, TPLAPPEND, "CONTROLS", "<A HREF=\"entitlements.html?offset=%d&amp;globallist=%d&amp;label=%s\"> << PREVIOUS < </A>",
					   offset - ENTITLEMENT_PAGE_SIZE,
					   show_global_list ? 1 : 0,
					   urlencode(vars, getParam(params, "label")));
		}

		// set next link if needed
		if(cardsize > ENTITLEMENT_PAGE_SIZE && offset < cardsize - ENTITLEMENT_PAGE_SIZE)
		{
			tpl_printf(vars, TPLAPPEND, "CONTROLS", "<A HREF=\"entitlements.html?offset=%d&amp;globallist=%d&amp;label=%s\"> > NEXT >> </A>",
					   offset + ENTITLEMENT_PAGE_SIZE,
					   show_global_list ? 1 : 0,
					   urlencode(vars, getParam(params, "label")));
		}

		if(!apicall)
		{
			tpl_printf(vars, TPLADD, "TOTALS", "card count=%d", cardsize);
			tpl_addVar(vars, TPLADD, "ENTITLEMENTCONTENT", tpl_getTpl(vars, "ENTITLEMENTCCCAMBIT"));
		}
		else
		{
			tpl_printf(vars, TPLADD, "APITOTALCARDS", "%d", cardsize);
		}

	}
	else
	{
		if(!apicall)
		{
			tpl_addVar(vars, TPLADD, "ENTITLEMENTCONTENT", tpl_getTpl(vars, "ENTITLEMENTGENERICBIT"));
			tpl_addVar(vars, TPLADD, "LOGHISTORY", "no cards found<BR>\n");
		}
		else
		{
			tpl_printf(vars, TPLADD, "APITOTALCARDS", "%d", 0);
		}
	}

}
#endif

static char *send_ncam_entitlement(struct templatevars *vars, struct uriparams *params, int32_t apicall)
{
	if(!apicall) { setActiveMenu(vars, MNU_READERS); }
	char *reader_ = getParam(params, "label");
#ifdef MODULE_CCCAM
#ifdef MODULE_CCCSHARE
	char *sharelist_ = getParam(params, "globallist");
	int32_t show_global_list = sharelist_ && sharelist_[0] == '1';
#else
	int32_t show_global_list = 0;
#endif

	struct s_reader *rdr = get_reader_by_label(getParam(params, "label"));
	if(show_global_list || cs_strlen(reader_) || (rdr && rdr->typ == R_CCCAM))
	{

		if(show_global_list || (rdr && rdr->typ == R_CCCAM && rdr->enable))
		{

			if(show_global_list)
			{
				tpl_addVar(vars, TPLADD, "READERNAME", "GLOBAL");
				tpl_addVar(vars, TPLADD, "APIHOST", "GLOBAL");
				tpl_addVar(vars, TPLADD, "APIHOSTPORT", "GLOBAL");
			}
			else
			{
				tpl_addVar(vars, TPLADD, "READERNAME", xml_encode(vars, rdr->label));
				tpl_addVar(vars, TPLADD, "APIHOST", xml_encode(vars, rdr->device));
				tpl_printf(vars, TPLADD, "APIHOSTPORT", "%d", rdr->r_port);
			}

			int32_t offset = atoi(getParam(params, "offset")); //should be 0 if parameter is missed on very first call
			if(offset < 0) { offset = 0; }
			int32_t cardsize;
#ifdef MODULE_CCCSHARE
			if(show_global_list)
			{
				int32_t i;
				LLIST **sharelist = get_and_lock_sharelist();
				if(sharelist)
				{
					LLIST *sharelist2 = ll_create("web-sharelist");
					for(i = 0; i < CAID_KEY; i++)
					{
						if(sharelist[i])
							{ ll_putall(sharelist2, sharelist[i]); }
					}
					struct cc_card **cardarray = get_sorted_card_copy(sharelist2, 0, &cardsize);
					ll_destroy(&sharelist2);
					print_cards(vars, params, cardarray, cardsize, 1, NULL, offset, apicall);
					unlock_sharelist();
					NULLFREE(cardarray);
				}
				else
				{
					unlock_sharelist();
				}
			}
			else
#endif
			{
				struct s_client *rc = rdr->client;
				struct cc_data *rcc = (rc) ? rc->cc : NULL;
				if(rcc && rcc->cards)
				{
					cs_readlock(__func__, &rcc->cards_busy);
					struct cc_card **cardarray = get_sorted_card_copy(rcc->cards, 0, &cardsize);
					print_cards(vars, params, cardarray, cardsize, 0, rdr, offset, apicall);
					cs_readunlock(__func__, &rcc->cards_busy);
					NULLFREE(cardarray);
				}
			}
		}
		else
		{
#else
	if(cs_strlen(reader_))
	{
		{
			struct s_reader *rdr;
#endif
			tpl_addVar(vars, TPLADD, "LOGHISTORY", "->");
			// normal non-cccam reader

			rdr = get_reader_by_label(reader_);

			if(rdr)
			{
				struct s_client *cl = rdr->client;
				if(rdr->ll_entitlements)
				{

					time_t now = time((time_t *)0);

					struct tm start_t, end_t;
					LL_ITER itr = ll_iter_create(rdr->ll_entitlements);
					S_ENTITLEMENT *item;

					tpl_addVar(vars, TPLAPPEND, "LOGHISTORY", "<BR><BR>New Structure:<BR>");
					char tbuffer[83];
#ifdef WITH_EMU
					char keyBuffer[1024];
#endif
					int jsondelimiter = 0;
					while((item = ll_iter_next(&itr)))
					{
#ifdef WITH_EMU
						if(item->isKey)
						{
							tpl_addVar(vars, TPLADD, "ENTSTARTDATE", "");
							tpl_addVar(vars, TPLADD, "ENTENDDATE", "");
							cs_hexdump(0, item->key, item->keyLength, keyBuffer, sizeof(keyBuffer));
							tpl_addVar(vars, TPLADD, "ENTEXPIERED", "e_valid");
							tpl_printf(vars, TPLADD, "ENTCAID", "%04X", item->caid);
							tpl_printf(vars, TPLADD, "ENTPROVID", "%08X", item->provid);
							tpl_addVar(vars, TPLADD, "ENTID", item->name);
							tpl_addVar(vars, TPLADD, "ENTCLASS", keyBuffer);
							if(item->isData) { tpl_addVar(vars, TPLADD, "ENTTYPE", "data"); }
							else { tpl_addVar(vars, TPLADD, "ENTTYPE", "key"); }
							tpl_addVar(vars, TPLADD, "ENTRESNAME", "");

							if((strcmp(getParam(params, "hideexpired"), "1") != 0) || (item->end > now))
								{ tpl_addVar(vars, TPLAPPEND, "READERENTENTRY", tpl_getTpl(vars, "ENTITLEMENTITEMBIT")); }

							continue;
						}
#endif

						localtime_r(&item->start, &start_t);
						localtime_r(&item->end, &end_t);

						if(!apicall)
							{ strftime(tbuffer, 30, "%Y-%m-%d", &start_t); }
						else
							{ strftime(tbuffer, 30, "%Y-%m-%dT%H:%M:%S%z", &start_t); }
						tpl_addVar(vars, TPLADD, "ENTSTARTDATE", tbuffer);

						if(!apicall)
							{ strftime(tbuffer, 30, "%Y-%m-%d", &end_t); }
						else
							{ strftime(tbuffer, 30, "%Y-%m-%dT%H:%M:%S%z", &end_t); }
						tpl_addVar(vars, TPLADD, "ENTENDDATE", tbuffer);

						tpl_addVar(vars, TPLADD, "ENTEXPIERED", item->end > now ? "e_valid" : "e_expired");
						tpl_printf(vars, TPLADD, "ENTCAID", "%04X", item->caid);
						tpl_printf(vars, TPLADD, "ENTPROVID", "%06X", item->provid);
						tpl_printf(vars, TPLADD, "ENTID", "%08X%08X", (uint32_t)(item->id >> 32), (uint32_t)item->id);
						tpl_printf(vars, TPLADD, "ENTCLASS", "%08X", item->class);
						tpl_addVar(vars, TPLADD, "ENTTYPE", entitlement_type[item->type]);

						const char *entresname;
						entresname = webif_encode_value(vars, get_tiername((uint16_t)(item->id & 0xFFFF), item->caid, tbuffer), apicall);
						if(!tbuffer[0])
							{ entresname = webif_encode_value(vars, get_provider(item->provid, item->caid, tbuffer, sizeof(tbuffer)), apicall); }
						tpl_addVar(vars, TPLADD, "ENTRESNAME", entresname);

						if((strcmp(getParam(params, "hideexpired"), "1") != 0) || (item->end > now))
							{ tpl_addVar(vars, TPLAPPEND, "READERENTENTRY", tpl_getTpl(vars, "ENTITLEMENTITEMBIT")); }

						if(apicall==2)
						{
							tpl_printf(vars, TPLAPPEND, "APIENTITLEMENTLIST","%s%s",jsondelimiter?",":"", tpl_getTpl(vars, "JSONENTITLEMENTBIT"));
							jsondelimiter++;
						}
					}
				}

				if(cl && cl->typ)
					{ tpl_printf(vars, TPLADD, "READERTYPE", "%c", cl->typ); }
				else
					{ tpl_addVar(vars, TPLADD, "READERTYPE", "null"); }
				tpl_addVar(vars, TPLADD, "READERNAME", xml_encode(vars, rdr->label));

				int8_t i, j;
				for(i = 0; i < 15; i++) { tpl_printf(vars, TPLAPPEND, "READERROM", "%c", rdr->rom[i]); }
				if(rdr->hexserial[0] || rdr->hexserial[1]) { i = 0; }
				else { i = 2; }
				if(rdr->hexserial[6] || rdr->hexserial[7]) { j = 8; }
				else { j = 6; }
				for(; i < j; i++)   { tpl_printf(vars, TPLAPPEND, "READERSERIAL", "%02X%s", rdr->hexserial[i], i < j - 1 ? " " : ""); }
				bool sa = false;
				for(i = 0; i < rdr->nprov; i++)
				{
					if(rdr->sa[i][0] || rdr->sa[i][1] || rdr->sa[i][2] || rdr->sa[i][3]) { sa = true; }
				}
				if(sa)
				{
					tpl_addVar(vars, TPLAPPEND, "READERPROVIDS", "<div id=\"""ProviderDiv""\" style=\"""display:none;""\">");
					for(i = 0; i < rdr->nprov; i++)
					{
						for(j = 0; j < 4; j++)  { tpl_printf(vars, TPLAPPEND, "READERPROVIDS", "%02X ", rdr->prid[i][j]); }
						tpl_addVar(vars, TPLAPPEND, "READERPROVIDS", i == 0 ? "(sysid)" : "&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;");
					
						if(rdr->sa[i][0] || rdr->sa[i][1] || rdr->sa[i][2] || rdr->sa[i][3])
						{
							tpl_printf(vars, TPLAPPEND, "READERPROVIDS", " SA:%02X%02X%02X%02X<BR>", rdr->sa[i][0], rdr->sa[i][1], rdr->sa[i][2], rdr->sa[i][3]);
						}
						else
						{
							tpl_addVar(vars, TPLAPPEND, "READERPROVIDS", "&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;<BR>");
						}
					}
					tpl_addVar(vars, TPLAPPEND, "SHOWPROVID", "\tfunction showProvider() {\n\t\tdocument.getElementById('ProviderDiv').style.display = \"""block""\";\n\t\tdocument.getElementById('providerButton').style.display = \"""none""\";\n\t\t}");
					tpl_addVar(vars, TPLAPPEND, "READERPROVIDS", "</div><input type=\"""button""\" name=\"""provider""\" id=\"""providerButton""\" value=\"""Show""\" title=\"""Show Providers""\" onclick=\"""showProvider()""\" style=\"""margin:auto;display:block""\" />");
				}
				else
				{
 					for(i = 0; i < rdr->nprov; i++)
 					{
 						for(j = 0; j < 4; j++)  { tpl_printf(vars, TPLAPPEND, "READERPROVIDS", "%02X ", rdr->prid[i][j]); }
						tpl_addVar(vars, TPLAPPEND, "READERPROVIDS", i == 0 ? "(sysid)<BR>" : "&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;<BR>");
					}
				}

#ifdef READER_VIDEOGUARD
				//CountryCode Vg card
				char add_nds_line = 0;
				if(rdr->VgCountryC[0])
				{
					for(i = 0; i < 3; i++) { tpl_printf(vars, TPLAPPEND, "READERCOUNTRYC", "%c", rdr->VgCountryC[i]); }
					add_nds_line = 1;
				}
				else
				{
					tpl_addVar(vars, TPLADD, "READERCOUNTRYC", "n/a");
				}

				//regional code for Vg card
				if(rdr->VgRegionC[0])
				{
					for(i = 0; i < 8; i++) { tpl_printf(vars, TPLAPPEND, "READER_RCODE", "%c", rdr->VgRegionC[i]); }
					add_nds_line = 1;
				}
				else
				{
					tpl_addVar(vars, TPLADD, "READER_RCODE", "n/a");
				}

				//Pin Vg card
				if(rdr->VgPin)
				{
					tpl_printf(vars, TPLAPPEND, "READERPIN", "%04i", rdr->VgPin);
					add_nds_line = 1;
				}
				else
				{
					tpl_addVar(vars, TPLADD, "READERPIN", "n/a");
				}

				//Fuse Vg card
				if(rdr->VgFuse)
				{
					tpl_printf(vars, TPLAPPEND, "READERFUSE", "%02X", rdr->VgFuse);
					add_nds_line = 1;
				}

				if(caid_is_videoguard(rdr->caid))
				{
					tpl_printf(vars, TPLAPPEND, "READERPAYLOAD", "%02X %02X %02X %02X %02X %02X", rdr->VgLastPayload[0],
						rdr->VgLastPayload[1], rdr->VgLastPayload[2], rdr->VgLastPayload[3], rdr->VgLastPayload[4], rdr->VgLastPayload[5]);
					add_nds_line = 1;
				}

				//credit on Vg card
				if(rdr->VgCredit)
				{
					tpl_printf(vars, TPLAPPEND, "READERCREDIT", "%i", rdr->VgCredit);
					add_nds_line = 1;
				}
				else
				{
					tpl_addVar(vars, TPLADD, "READERCREDIT", "n/a");
				}
#endif

				if(rdr->card_valid_to)
				{
					struct tm vto_t;
					char vtobuffer[30];
					localtime_r(&rdr->card_valid_to, &vto_t);
					strftime(vtobuffer, 30, "%Y-%m-%d", &vto_t);
					tpl_addVar(vars, TPLADD, "READERCARDVALIDTO", vtobuffer);
				}
				else
				{
					tpl_addVar(vars, TPLADD, "READERCARDVALIDTO", "n/a");
				}

				if(rdr->irdId[0])
				{
					if(rdr->irdId[0] != 0xFF && rdr->irdId[1] != 0xFF && rdr->irdId[2] != 0xFF && rdr->irdId[3] != 0xFF)
					{
						tpl_addVar(vars, TPLAPPEND, "READERIRDID", "<div id=\"""IrdidDiv""\" style=\"""display:none;""\">");
						for(i = 0; i < 4; i++)  { tpl_printf(vars, TPLAPPEND, "READERIRDID", "%02X ", rdr->irdId[i]); }
						tpl_addVar(vars, TPLAPPEND, "SHOWIRDID", "\tfunction showirdId() {\n\t\tdocument.getElementById('IrdidDiv').style.display = \"""block""\";\n\t\tdocument.getElementById('irdidButton').style.display = \"""none""\";\n\t\t}");
						tpl_addVar(vars, TPLAPPEND, "READERIRDID", "</div><input type=\"""button""\" name=\"""irdid""\" id=\"""irdidButton""\" value=\"""Show""\" title=\"""Show IrdId""\" onclick=\"""showirdId()""\" style=\"""margin:auto;display:block""\" />");
					}
					else
					{
						for(i = 0; i < 4; i++)  { tpl_printf(vars, TPLAPPEND, "READERIRDID", "%02X ", rdr->irdId[i]); }
					}
				}
				else
				{
					tpl_addVar(vars, TPLADD, "READERIRDID", "n/a");
				}

				if(rdr->card_atr_length)
					for(i = 0; i < rdr->card_atr_length; i++) { tpl_printf(vars, TPLAPPEND, "READERATR", "%02X ", rdr->card_atr[i]); }

				if(caid_is_seca(rdr->caid) || caid_is_viaccess(rdr->caid))
				{
					if(rdr->maturity == 0xF)
					{
						tpl_printf(vars, TPLAPPEND, "READERMATURITY", "%s ", "no limit");
					}
					else
					{
						tpl_printf(vars, TPLAPPEND, "READERMATURITY", "%d+", rdr->maturity);
					}
				}
				else
				{
					tpl_printf(vars, TPLAPPEND, "READERMATURITY", "%s ", "n/a");
				}

				if (rdr->csystem)
					tpl_addVar(vars, TPLADD, "READERCSYSTEM", rdr->csystem->desc);

#ifdef READER_VIDEOGUARD
				if(add_nds_line)
				{
					tpl_addVar(vars, TPLADD, "ENTITLEMENTCONTENTNDS", tpl_getTpl(vars, "ENTITLEMENTBITNDS"));
				}
#endif
				tpl_addVar(vars, TPLADD, "ENTITLEMENTCONTENT", tpl_getTpl(vars, "ENTITLEMENTBIT"));
			}
			else
			{
				tpl_addMsg(vars, "Reader does not exist or is not started!");
			}
		}

	}
	else
	{
		tpl_addVar(vars, TPLADD, "ENTITLEMENTCONTENT", tpl_getTpl(vars, "ENTITLEMENTGENERICBIT"));
	}

	if(!apicall)
		{ return tpl_getTpl(vars, "ENTITLEMENTS"); }
	else
	{
		if(apicall==1)
			{ return tpl_getTpl(vars, "APICCCAMCARDLIST"); }
		else
			{ return tpl_getTpl(vars, "JSONENTITLEMENTS"); }
	}
}

#ifdef WEBIF_LIVELOG
static char *send_ncam_logpoll(struct templatevars * vars, struct uriparams * params)
{

	uint64_t lastid = 0;

#ifdef WITH_DEBUG
	tpl_addVar(vars, TPLADD, "LOG_DEBUGMENU", tpl_getTpl(vars, "LOGDEBUGMENU"));
#endif
	tpl_addVar(vars, TPLADD, "LOG_SIZEMENU", tpl_getTpl(vars, "LOGSIZEMENU"));
	tpl_addVar(vars, TPLADD, "TITLEADD1", "Move mouse over log-window to stop scroll");

	if(strcmp(getParam(params, "lastid"), "start") == 0){
		setActiveMenu(vars, MNU_LIVELOG);
		return tpl_getTpl(vars, "LOGPAGE");
	}
	else
	{
		lastid = strtoull(getParam(params, "lastid"), NULL, 10);
	}

	char *dot = ""; //Delimiter

#ifdef WITH_DEBUG
	char *debuglvl = getParam(params, "debug");
	if(cs_strlen(debuglvl) > 0 && !cfg.http_readonly) {
		int32_t dblvl = atoi(debuglvl);
		if(cs_dblevel != dblvl) {
			if(dblvl >= 0 && dblvl <= 65535) { cs_dblevel = dblvl; }
			cs_log("%s debug_level=%d", "all", cs_dblevel);
		}
	}
	tpl_printf(vars, TPLAPPEND, "DATA","%s\"debug\":\"%d\"", dot, cs_dblevel);
	dot = ",";
	tpl_printf(vars, TPLAPPEND, "DATA","%s\"maxdebug\":\"%d\"",dot, MAX_DEBUG_LEVELS);
#endif

	if(cfg.loghistorylines == 0){
		tpl_printf(vars, TPLAPPEND, "DATA","%s\"logdisabled\":\"1\"",dot);
		return tpl_getTpl(vars, "POLL");
	}

	tpl_printf(vars, TPLAPPEND, "DATA", "%s\"lines\":[", dot);

	if(log_history)
	{
		LL_ITER it = ll_iter_create(log_history);
		struct s_log_history *hist;

		dot = "";

		while((hist = (struct s_log_history*)ll_iter_next(&it)))
		{
			uint64_t id = hist->counter;
			if(id <= lastid)
				{ continue; }

			char p_usr[32];
			size_t pos1 = strcspn(hist->txt, "\t") + 1;
			cs_strncpy(p_usr, hist->txt , pos1 > sizeof(p_usr) ? sizeof(p_usr) : pos1);

			char *p_txt = hist->txt + pos1;

			pos1 = strcspn(p_txt, "\n") + 1;
			char str_out[pos1];
			cs_strncpy(str_out, p_txt, pos1);

			char *enc_out = xml_encode(vars, str_out);
			size_t b64_str_in = cs_strlen(enc_out);
			size_t b64_str_out = 32 + BASE64_LENGTH(b64_str_in);
			char *b64_str_out_buf;
			if(!cs_malloc(&b64_str_out_buf, b64_str_out))
				{ continue; }
			base64_encode(enc_out, b64_str_in, b64_str_out_buf, b64_str_out);

			tpl_printf(vars, TPLAPPEND, "DATA","%s{\"id\":\"%" PRIu64 "\",\"usr\":\"%s\",\"line\":\"%s\"}",
									dot,
									id,
									urlencode(vars, xml_encode(vars, p_usr)),
									b64_str_out_buf);
			dot = ","; // next in Array with leading delimiter
			NULLFREE(b64_str_out_buf);
		}
	}

	tpl_addVar(vars, TPLAPPEND, "DATA", "]");
	return tpl_getTpl(vars, "POLL");
}
#endif

static char *send_ncam_status(struct templatevars * vars, struct uriparams * params, int32_t apicall)
{
	const char *usr;
	int32_t lsec, isec, chsec, con, cau = 0;
	time_t now = time((time_t *)0);
	struct tm lt;
	int delimiter=0;

	if(!apicall)
	{
		setActiveMenu(vars, MNU_STATUS);
		if (config_enabled(WITH_LB))
			tpl_addVar(vars, TPLADD, "STATUSCOL14HEAD","LB Value/");
	}
	if(strcmp(getParam(params, "action"), "kill") == 0 && !webif_deny_readonly(vars))
	{
		char *cptr = getParam(params, "threadid");
		struct s_client *cl = NULL;
		if(cs_strlen(cptr) > 1)
			{ sscanf(cptr, "%p", (void **)(void *)&cl); }

		cs_readlock(__func__, &clientlist_lock);
		if(cl && is_valid_client(cl) && (cl->typ == 'c' || cl->typ == 'm'))
		{
			const char *cl_usr = username(cl);
			if(cl->account && is_dvbapi_usr(cl->account->usr))
			{
				cs_log("WebIF from %s requests to kill dvbapi client %s -> ignoring!", cs_inet_ntoa(GET_IP()), cl_usr);
			}
			else
			{
				kill_thread(cl);
				cs_log("Client %s killed by WebIF from %s", cl_usr, cs_inet_ntoa(GET_IP()));
			}
		}
		cs_readunlock(__func__, &clientlist_lock);
	}

	if(strcmp(getParam(params, "action"), "resetuserstats") == 0 && !webif_deny_readonly(vars))
	{
		clear_info_clients_stats();
	}
	if(strcmp(getParam(params, "action"), "resetreaderstats") == 0 && !webif_deny_readonly(vars))
	{
		clear_info_readers_stats();
	}
	if(strcmp(getParam(params, "action"), "restart") == 0 && !webif_deny_readonly(vars))
	{
		struct s_reader *rdr = get_reader_by_label(getParam(params, "label"));
		if(rdr)
		{
			if(rdr->typ != R_GBOX)
				{
					add_job(rdr->client, ACTION_READER_RESTART, NULL, 0);
				}
#ifdef MODULE_GBOX
			else
				{
					restart_gbox_peer(rdr->label, 0, 0);
				}
#endif
			cs_log("Reader %s restarted by WebIF from %s", rdr->label, cs_inet_ntoa(GET_IP()));
		}
	}

	char *debuglvl = getParam(params, "debug");
	if(cs_strlen(debuglvl) > 0 && !webif_deny_readonly(vars))
	{
#ifndef WITH_DEBUG
		cs_log("*** Warning: Debug Support not compiled in ***");
#else
		int32_t dblvl = atoi(debuglvl);
		if(dblvl >= 0 && dblvl <= 65535) { cs_dblevel = dblvl; }
		cs_log("%s debug_level=%d", "all", cs_dblevel);
#endif
	}

	char *hide = getParam(params, "hide");
	if(cs_strlen(hide) > 0 && !webif_deny_readonly(vars))
	{
		struct s_client *hideidx = NULL;
		sscanf(hide, "%p", (void **)(void *)&hideidx);

		cs_readlock(__func__, &clientlist_lock);
		if(hideidx && is_valid_client(hideidx))
			{ hideidx->wihidden = 1; }
		cs_readunlock(__func__, &clientlist_lock);
	}

	char *hideidle = getParam(params, "hideidle");
	if(cs_strlen(hideidle) > 0 && !webif_deny_readonly(vars))
	{
		if(atoi(hideidle) == 2)
		{
			struct s_client *cl;
			cs_readlock(__func__, &clientlist_lock);
			for(cl = first_client; cl ; cl = cl->next)
			{
				if(cl->typ == 's' || cl->typ == 'h' || cl->typ == 'm'){
					cl->wihidden = 0;
				}
			}
			cs_readunlock(__func__, &clientlist_lock);
		}
		else if(atoi(hideidle) == 3)
		{
			struct s_client *cl;
			cs_readlock(__func__, &clientlist_lock);
			for(cl = first_client; cl ; cl = cl->next)
			{
				if(cl->typ == 'r'){
					cl->wihidden = 0;
				}
			}
			cs_readunlock(__func__, &clientlist_lock);
		}
		else if(atoi(hideidle) == 4)
		{
			struct s_client *cl;
			cs_readlock(__func__, &clientlist_lock);
			for(cl = first_client; cl ; cl = cl->next)
			{
				if(cl->typ == 'p'){
					cl->wihidden = 0;
				}
			}
			cs_readunlock(__func__, &clientlist_lock);
		}
		else if(atoi(hideidle) == 5)
		{
			struct s_client *cl;
			cs_readlock(__func__, &clientlist_lock);
			for(cl = first_client; cl ; cl = cl->next)
			{
				if(cl->typ == 'c'){
					cl->wihidden = 0;
				}
			}
			cs_readunlock(__func__, &clientlist_lock);
		}
		else
		{
			int32_t oldval = cfg.http_hide_idle_clients;
			config_set("webif", "httphideidleclients", hideidle);
			if(oldval != cfg.http_hide_idle_clients)
			{
				refresh_ncam(REFR_SERVER);
			}
		}
	}

	if(cfg.http_hide_idle_clients > 0) { tpl_addVar(vars, TPLADD, "HIDEIDLECLIENTSSELECTED1", "selected"); }
	else { tpl_addVar(vars, TPLADD, "HIDEIDLECLIENTSSELECTED0", "selected"); }

	tpl_addVar(vars, TPLADD, "SRVIDFILE", use_srvid2 ? "ncam.srvid2" : "ncam.srvid");

	int32_t user_count_all = 0, user_count_shown = 0, user_count_active = 0;
	int32_t reader_count_all = 0, reader_count_conn = 0, reader_count_off = 0;
	int32_t proxy_count_all = 0, proxy_count_conn = 0, proxy_count_off = 0;
	int32_t server_count_all = 0, server_count_shown = 0, server_count_hidden = 0;
	int32_t monitor_count_all = 0, monitor_count_shown = 0;
	int32_t shown;

	int32_t total_readers = 0;
	int32_t active_readers = 0;
	int32_t disabled_readers = 0;
	int32_t connected_readers = 0;

	struct s_client *cl;
	int8_t filtered;

	cs_readlock(__func__, &readerlist_lock);
	cs_readlock(__func__, &clientlist_lock);
	for(cl = first_client; cl ; cl = cl->next)
	{
#if defined(MODULE_CCCAM) && defined(CS_CACHEEX_AIO)
		struct cc_data *cc = cl->cc;
#endif
		if(cl->kill) { continue; }
#ifdef CS_CACHEEX
		if(get_module(cl)->listenertype != LIS_CSPUDP)
		{
#endif

			// Reset template variables
			tpl_addVar(vars, TPLADD, "LBLRPSTRVALUE", "");
			tpl_addVar(vars, TPLADD, "CLIENTLBVALUE", "");
			tpl_addVar(vars, TPLADD, "LASTREADER", "");
			tpl_addVar(vars, TPLADD, "CLIENTPROTO", "");
			tpl_addVar(vars, TPLADD, "CLIENTDESCRIPTION", "");
			tpl_addVar(vars, TPLADD, "CLIENTLASTRESPONSETIME", "");
			tpl_addVar(vars, TPLADD, "CLIENTLASTRESPONSETIMEHIST", "");
			tpl_addVar(vars, TPLADD, "UPICMISSING" , "");
			tpl_addVar(vars, TPLADD, "ENTITLEMENTS", "");
			tpl_addVar(vars, TPLADD, "READERNAMEENC", "");
			tpl_addVar(vars, TPLADD, "TOTENTITLEMENTS", "");
			tpl_addVar(vars, TPLADD, "USERENC", "");
			tpl_addVar(vars, TPLADD, "MSVALUE", "");

			if(cl->typ == 'c')
				{ user_count_all++; }
			else if(cl->typ == 'p')
				{
					proxy_count_all++;
					if((cl->reader->typ == R_GBOX && cl->reader->card_status != CARD_INSERTED && cl->reader->card_status != NO_CARD) ||
							(cl->reader->typ != R_GBOX && cl->reader->card_status != CARD_INSERTED))
						{ proxy_count_off++; }
				}
			else if(cl->typ == 'r')
				{ reader_count_all++; if(cl->reader->card_status != CARD_INSERTED) { reader_count_off++; } }
			else if(cl->typ == 's' || cl->typ == 'h')
				{ server_count_all++; if(cl->wihidden) {server_count_hidden++;} }
			else if(cl->typ == 'm')
				{ monitor_count_all++; }

			shown = 0;
			if(cl->wihidden != 1)
			{
				filtered = !(cfg.http_hide_idle_clients != 1 || cl->typ != 'c' || (now - cl->lastecm) <= cfg.hideclient_to);
				if(!filtered && cfg.http_hide_type)
				{
					char *p = cfg.http_hide_type;
					while(*p && !filtered)
					{
						char type = *p++;
#ifdef CS_CACHEEX
						filtered = (type == cl->typ) || (type == 'x' && (cl->typ == 'p' || cl->typ == 'r') && (cl->reader && cl->reader->cacheex.mode));
#else
						filtered = (type == cl->typ);
#endif
#ifdef WITH_EMU
						if(type == 'e' && cl->typ == 'r' && cl->reader->typ == R_EMU) filtered = 1;
#endif
					}
				}

				if(!filtered)
				{
					if(cl->typ == 'c')
					{
						user_count_shown++;
						if(cfg.http_hide_idle_clients != 1 && cfg.hideclient_to > 0 && (now - cl->lastecm) <= cfg.hideclient_to)
						{
							user_count_active++;
						}
					}
					else if(cl->typ == 's' || cl->typ == 'h')
					{
						server_count_shown++;
					}
					else if(cl->typ == 'm')
					{
						monitor_count_shown++;
					}
					else if(cl->typ == 'r')
					{
						reader_count_conn++;
					}
					else if(cl->typ == 'p')
					{
						proxy_count_conn++;
					}

					if(cl->typ == 'c' || cl->typ == 'r' || cl->typ == 'p')
					{
						if(cl->lastecm >= cl->login && cl->lastecm >= cl->logout) { isec = now - cl->lastecm; }
						else if(cl->logout >= cl->login) { isec = now - cl->logout; }
						else { isec = now - cl->login; }
					}
					else { isec = now - cl->last; }

					shown = 1;
					lsec = now - cl->login;
					chsec = now - cl->lastswitch;
					usr = username(cl);

					if((cl->typ == 'r') || (cl->typ == 'p')) { usr = cl->reader->label; }

					if(cl->dup) { con = 2; }
					else if((cl->tosleep) && (now - cl->lastswitch > cl->tosleep)) { con = 1; }
					else { con = 0; }

					// no AU reader == 0 / AU ok == 1 / Last EMM > aulow == -1
					if(cl->typ == 'c' || cl->typ == 'p' || cl->typ == 'r')
					{
						if((cl->typ == 'c' && ll_count(cl->aureader_list) == 0) || ((cl->typ == 'p' || cl->typ == 'r') && cl->reader->audisabled)) { cau = 0; }
						else if((now - cl->lastemm) / 60 > cfg.aulow) { cau = -1; }
						else { cau = 1; }

						if(cau == 0)
						{
							tpl_addVar(vars, TPLADD, "CLIENTCAUHTTP", "OFF");
						}
						else
						{
							if(cau == -1)
							{ tpl_addVar(vars, TPLADD, "CLIENTCAUHTTP", !apicall?"<A HREF=\"#\" CLASS=\"tooltip\">ON":""); }
							else
							{ tpl_addVar(vars, TPLADD, "CLIENTCAUHTTP", !apicall?"<A HREF=\"#\" CLASS=\"tooltip\">ACTIVE":""); }
							tpl_addVar(vars, TPLAPPEND, "CLIENTCAUHTTP", !apicall?"<SPAN>":"");
							if(cl->typ == 'c')
							{
								struct s_reader *rdr;
								LL_ITER itr = ll_iter_create(cl->aureader_list);
								while((rdr = ll_iter_next(&itr)))
								{
									if(rdr->audisabled)
									{ tpl_printf(vars, TPLAPPEND, "CLIENTCAUHTTP", "(%s)<BR>", xml_encode(vars, rdr->label)); }
									else
									{ tpl_printf(vars, TPLAPPEND, "CLIENTCAUHTTP", "%s<BR>", xml_encode(vars, rdr->label)); }
								}
							}
							else { tpl_addVar(vars, TPLAPPEND, "CLIENTCAUHTTP", xml_encode(vars, cl->reader->label)); }
							tpl_addVar(vars, TPLAPPEND, "CLIENTCAUHTTP", !apicall?"</SPAN></A>":"");
						}
					}
					else
					{
						cau = 0;
						tpl_addVar(vars, TPLADD, "CLIENTCAUHTTP", "");
					}
					localtime_r(&cl->login, &lt);

					if(cl->typ == 'c' || cl->typ == 'm')
					{
						if(cl->account && cl->account->description)
							tpl_printf(vars, TPLADD, "CLIENTDESCRIPTION","%s(%s)",!apicall?"&#13;":"",webif_encode_value(vars, cl->account->description, apicall));
						else
							tpl_addVar(vars, TPLADD, "CLIENTDESCRIPTION", "");
					}
					else if(cl->typ == 'p' || cl->typ == 'r')
					{
						if(cl->reader && cl->reader->description)
							tpl_printf(vars, TPLADD, "CLIENTDESCRIPTION","%s(%s)",!apicall?"&#13;":"",webif_encode_value(vars, cl->reader->description, apicall));
						else
							tpl_addVar(vars, TPLADD, "CLIENTDESCRIPTION", "");
					}
					if(!apicall)
					{
						tpl_addVar(vars, TPLADD, "LBL", xml_encode(vars, usr));
						tpl_printf(vars, TPLADD, "CID", "%p", cl);
						if(cl->typ == 'c' || cl->typ == 'm')
						{
							tpl_addVar(vars, TPLADD, "TARGET", "User");
							tpl_addVar(vars, TPLADD, "CSIDX", tpl_getTpl(vars, "STATUSKBUTTON"));
						}
						else if(cl->typ == 'p')
						{
							tpl_addVar(vars, TPLADD, "TARGET", "Proxy");
							tpl_addVar(vars, TPLADD, "LBLENC", urlencode(vars, usr));
							tpl_addVar(vars, TPLADD, "CSIDX", tpl_getTpl(vars, "STATUSRBUTTON"));
						}
						else if(cl->typ == 'r')
						{
							tpl_addVar(vars, TPLADD, "TARGET", "Reader");
							tpl_addVar(vars, TPLADD, "LBLENC", urlencode(vars, usr));
							tpl_addVar(vars, TPLADD, "CSIDX", tpl_getTpl(vars, "STATUSRBUTTON"));
						}
						else if (cl->typ == 'h' || cl->typ == 's')
						{
							tpl_addVar(vars, TPLADD, "TARGET", "Server");
							tpl_addVar(vars, TPLADD, "CSIDX", "");
						}
						tpl_addVar(vars, TPLADD, "HIDEIDX", tpl_getTpl(vars, "STATUSHBUTTON"));
						tpl_printf(vars, TPLADD, "CSIDXPLAIN", "id_%p", cl);
					}
					else
					{
						tpl_printf(vars, TPLADD, "HIDEIDX", "%p", cl);
						tpl_printf(vars, TPLADD, "CSIDX", "id_%p", cl);
					}
					tpl_printf(vars, TPLADD, "CLIENTTYPE", "%c", cl->typ);
					tpl_printf(vars, TPLADD, "CLIENTCNR", "%d", get_threadnum(cl));
					tpl_addVar(vars, TPLADD, "CLIENTUSER", xml_encode(vars, usr));

					tpl_addVar(vars, TPLADD, "STATUSUSERICON", xml_encode(vars, usr));
					if (cl->typ == 'c' || cl->typ == 'm')
					{
						tpl_addVar(vars, TPLADD, "USERNAME", xml_encode(vars, usr));
						tpl_addVar(vars, TPLADD, "USERENC", urlencode(vars, usr));
					}
					else if (cl->typ == 'p' || cl->typ == 'r')
					{
						tpl_addVar(vars, TPLADD, "READERNAME", xml_encode(vars, usr));
						tpl_addVar(vars, TPLADD, "READERNAMEENC", urlencode(vars, usr));
					}

					bool picon_shown = false;
					const char *status_user_icon_tpl = NULL;

					char picon_name[32];
					if(cfg.http_showpicons)
					{
						if(picon_exists(xml_encode(vars, usr)))
						{
							switch (cl->typ)
							{
							case 'm': // Fall through
							case 'c': status_user_icon_tpl = "SUSERICON"; picon_shown = true; break;
							case 'p': // Fall through
							case 'r': status_user_icon_tpl = "SREADERICON"; picon_shown = true; break;
							}
						}
						else
							tpl_printf(vars, TPLADD, "UPICMISSING", "%smissing icon: IC_%s.tpl",!apicall?"&#13;":"",xml_encode(vars, usr));
					}

					if (!picon_shown)
					{
						switch (cl->typ)
						{
						case 'm': // Fall through
						case 'c': status_user_icon_tpl = "SUSER"; break;
						case 'p': // Fall through
						case 'r': status_user_icon_tpl = "SREADER"; break;
						}
					}

					if (status_user_icon_tpl)
						tpl_addVar(vars, TPLADD, "STATUSUSERICON", tpl_getTpl(vars, status_user_icon_tpl));

					tpl_printf(vars, TPLADD, "CLIENTCAU", "%d", cau);
					if(!apicall)
					{
						if(cl->typ == 'c' || cl->typ == 'p' || cl->typ == 'r')
						{
							if(cl->crypted) { tpl_addVar(vars, TPLADD, "CLIENTCRYPTED", "ON"); }
							else { tpl_addVar(vars, TPLADD, "CLIENTCRYPTED", "OFF"); }
						}
						else { tpl_addVar(vars, TPLADD, "CLIENTCRYPTED", ""); }
					}
					else { tpl_printf(vars, TPLADD, "CLIENTCRYPTED", "%d", cl->crypted); }

					if(cl->typ == 'r' && cl->reader && !is_network_reader(cl->reader))
						{ tpl_addVar(vars, TPLADD, "CLIENTIP", "local"); }
					else if(IP_ISSET(cl->ip))
						{ tpl_addVar(vars, TPLADD, "CLIENTIP", cs_inet_ntoa(cl->ip)); }
					else if((cl->typ == 'p' || cl->typ == 'r') && cl->reader && cl->reader->tcp_connected)
						{ tpl_addVar(vars, TPLADD, "CLIENTIP", "camd.socket"); }
					else if(cl->typ == 'c' && cl->login > cl->logout)
						{ tpl_addVar(vars, TPLADD, "CLIENTIP", "camd.socket"); }
					else
						{ tpl_addVar(vars, TPLADD, "CLIENTIP", ""); }

					tpl_printf(vars, TPLADD, "CLIENTPORT", "%d", cl->port);
					const char *proto = client_get_proto(cl);
#ifdef CS_CACHEEX_AIO
					if(cl &&
						(  (cl->typ == 'c' && cl->account && cl->account->cacheex.feature_bitfield)
						|| (cl->c35_extmode > 1)
#ifdef MODULE_CCCAM
						|| (cc && cc->extended_lg_flagged_cws)
#endif
						|| (cl->typ == 'p' && cl->reader && cl->reader->cacheex.feature_bitfield))
					 )
					{
						char new_proto[64];
						snprintf(new_proto, sizeof(new_proto), "%s (cx-aio)", proto);
						webif_add_client_proto(vars, cl, new_proto, apicall);
					}
					else
					{
#endif
					webif_add_client_proto(vars, cl, proto, apicall);
#ifdef CS_CACHEEX_AIO
					}
#endif
					if(!apicall)
					{
						if((cl->typ != 'p' && cl->typ != 'r') || cl->reader->card_status == CARD_INSERTED)
						{
							tpl_printf(vars, TPLADD, "CLIENTLOGINDATE", "%04d-%02d-%02d<BR>%02d:%02d:%02d", lt.tm_year + 1900, lt.tm_mon + 1, lt.tm_mday, lt.tm_hour, lt.tm_min, lt.tm_sec);
							tpl_addVar(vars, TPLADD, "CLIENTLOGINSECS", sec2timeformat(vars, lsec));
						}
						else
						{
							tpl_addVar(vars, TPLADD, "CLIENTLOGINDATE", "");
							tpl_addVar(vars, TPLADD, "CLIENTLOGINSECS", "");
						}
					}
					else
					{
						tpl_printf(vars, TPLADD, "CLIENTLOGINDATEFMT", "%04d-%02d-%02d %02d:%02d:%02d", lt.tm_year + 1900, lt.tm_mon + 1, lt.tm_mday, lt.tm_hour, lt.tm_min, lt.tm_sec);
						char tbuffer [30];
						strftime(tbuffer, 30, "%Y-%m-%dT%H:%M:%S%z", &lt);
						tpl_addVar(vars, TPLADD, "CLIENTLOGINDATE", tbuffer);
						tpl_printf(vars, TPLADD, "CLIENTLOGINSECS", "%d", lsec);
					}

					//load historical values from ringbuffer
					char *value = get_ecm_historystring(cl);
					tpl_addVar(vars, TPLADD, "CLIENTLASTRESPONSETIMEHIST", value);
					free_mk_t(value);

					if((cl->typ == 'c' || cl->typ == 'p' || cl->typ == 'r') && (isec < cfg.hideclient_to || cfg.hideclient_to == 0 || (cl->typ == 'c' && cl->account && is_dvbapi_usr(cl->account->usr))))
					{
						if(((cl->typ == 'c')) && (cl->lastreader[0]))
						{
							tpl_printf(vars, TPLADD, "MSVALUE", PRINTF_LOCAL_D, cl->cwlastresptime);
							if(apicall)
							{
								tpl_addVar(vars, TPLADD, "LASTREADER", (cl->last_caid == NO_CAID_VALUE || isec > cfg.hideclient_to ) ? "" : webif_encode_value(vars, cl->lastreader, apicall));
								tpl_addVar(vars, TPLADD, "READERNAMEENC", urlencode(vars, cl->lastreader));
							}
							else
							{
#ifdef WITH_LB
								tpl_addVar(vars, TPLADD, "LBLVALUE", xml_encode(vars, cl->lastreader));
								char *cache_suffix = strstr(cl->lastreader, " (cache)");
								if(cache_suffix)
								{
									char lastreader_tmp[sizeof(cl->lastreader)];
									size_t prefix_len = (size_t)(cache_suffix - cl->lastreader);
									if(prefix_len >= sizeof(lastreader_tmp)) { prefix_len = sizeof(lastreader_tmp) - 1; }
									memcpy(lastreader_tmp, cl->lastreader, prefix_len);
									lastreader_tmp[prefix_len] = '\0';
									tpl_addVar(vars, TPLADD, "CLIENTLBVALUE", tpl_getVar(vars, "LBLRPSTRVALUE"));
									tpl_addVar(vars, TPLADD, "LBLVALUEENC", urlencode(vars, lastreader_tmp));
									tpl_addVar(vars, TPLADD, "LBLVALUETITLE", xml_encode(vars, lastreader_tmp));
								}
								else
								{
									tpl_addVar(vars, TPLADD, "LBLVALUEENC", urlencode(vars, cl->lastreader));
									tpl_addVar(vars, TPLADD, "LBLVALUETITLE", xml_encode(vars, cl->lastreader));
								}
								tpl_addVar(vars, TPLAPPEND, "CLIENTLBVALUE", tpl_getTpl(vars, "CLIENTLBLVALUEBIT"));
#else
								tpl_printf(vars, TPLAPPEND, "CLIENTLBVALUE", useLocal ? "%s (%'d ms)" : "%s (%d ms)", xml_encode(vars, cl->lastreader), cl->cwlastresptime);
#endif
							}
							if(cl->last_caid == NO_CAID_VALUE || isec > cfg.hideclient_to) tpl_addVar(vars, TPLADD, "CLIENTLBVALUE", "");
						}
						if(cl->last_caid != NO_CAID_VALUE || cl->last_srvid != NO_SRVID_VALUE)
						{
							char channame[CS_SERVICENAME_SIZE];
							const char *lastprovidername;

							get_servicename_or_null(cl, cl->last_srvid, cl->last_provid, cl->last_caid, channame, sizeof(channame));
							if(channame[0] == '\0')
							{
								cs_strncpy(channame, "unknown", sizeof(channame));
							}

							lastprovidername = get_cl_lastprovidername(cl);

							tpl_printf(vars, TPLADD, "CLIENTCAID", "%04X", cl->last_caid);
							tpl_printf(vars, TPLADD, "CLIENTPROVID", "%06X", cl->last_provid);
							tpl_printf(vars, TPLADD, "CLIENTSRVID", "%04X", cl->last_srvid);
							tpl_printf(vars, TPLADD, "CLIENTSRVPROVIDER", "%s%s%s", (lastprovidername[0] != '\0' && strcmp(lastprovidername, " ")) ? " [" : "", xml_encode(vars, lastprovidername), (lastprovidername[0] != '\0' && strcmp(lastprovidername, " ")) ? "]" : "");
							tpl_addVar(vars, TPLADD, "CLIENTSRVNAME", xml_encode(vars, channame));
							tpl_printf(vars, TPLADD, "CLIENTLASTRESPONSETIME", "%d", cl->cwlastresptime ? cl->cwlastresptime : 1);
							tpl_addVar(vars, TPLADD, "CLIENTSRVTYPE", cl->last_srvidptr && cl->last_srvidptr->type ? xml_encode(vars, cl->last_srvidptr->type) : "");
							tpl_addVar(vars, TPLADD, "CLIENTSRVDESCRIPTION", cl->last_srvidptr && cl->last_srvidptr->desc ? xml_encode(vars, cl->last_srvidptr->desc) : "");
							tpl_addVar(vars, TPLADD, "CLIENTTIMEONCHANNEL", sec2timeformat(vars, chsec));
							if(cfg.http_showpicons && cl->last_srvid)
							{
								char picon_channame[30];
								int8_t picon_ok = 0;

								get_picon_servicename_or_null(cl, cl->last_srvid, cl->last_provid, cl->last_caid, picon_channame, sizeof(picon_channame));
								if(picon_channame[0])
								{
									snprintf(picon_name, sizeof(picon_name) / sizeof(char) - 1, "%s", picon_channame);
									picon_ok = picon_exists(picon_name);
									if(picon_ok) tpl_addVar(vars, TPLADD, "PICONNAME", picon_name);

									if(!picon_ok && picon_servicename_remve_hd(picon_channame, sizeof(picon_channame)))
									{
										snprintf(picon_name, sizeof(picon_name) / sizeof(char) - 1, "%s", picon_channame);
										picon_ok = picon_exists(picon_name);
										if(picon_ok) tpl_addVar(vars, TPLADD, "PICONNAME", picon_name);
									}
								}
								if(!picon_ok)
								{
									snprintf(picon_name, sizeof(picon_name) / sizeof(char) - 1, "%04X_%06X_%04X", cl->last_caid, cl->last_provid, cl->last_srvid);
									tpl_addVar(vars, TPLADD, "PICONNAME", picon_name);
									picon_ok = picon_exists(picon_name);
								}
								if(!picon_ok)
								{
									snprintf(picon_name, sizeof(picon_name) / sizeof(char) - 1, "%04X_%04X", cl->last_caid, cl->last_srvid);
									picon_ok = picon_exists(picon_name);
									if(picon_ok) tpl_addVar(vars, TPLADD, "PICONNAME", picon_name);
								}
								if(!picon_ok)
								{
									snprintf(picon_name, sizeof(picon_name) / sizeof(char) - 1, "0000_%04X", cl->last_srvid);
									picon_ok = picon_exists(picon_name);
									if(picon_ok) tpl_addVar(vars, TPLADD, "PICONNAME", picon_name);
								}
								if(picon_ok)
								{
									tpl_addVar(vars, TPLADDONCE, "CURRENTPICON", tpl_getTpl(vars, "CLIENTCURRENTCHANNELPIC"));
								}
								else
								{
									tpl_addVar(vars, TPLADDONCE, "CURRENTPICON", tpl_getTpl(vars, "CLIENTCURRENTCHANNEL"));
									tpl_addVar(vars, TPLADD, "PICONNAME", "");
								}
							}
							else
							{
								tpl_addVar(vars, TPLADDONCE, "CURRENTPICON", tpl_getTpl(vars, "CLIENTCURRENTCHANNELBIT"));
								tpl_addVar(vars, TPLADD, "PICONNAME", "0000_0000");
							}
						}
						else
						{
							tpl_addVar(vars, TPLADD, "CLIENTCAID", "0000");
							tpl_addVar(vars, TPLADD, "CLIENTPROVID", "000000");
							tpl_printf(vars, TPLADD, "CLIENTSRVID", "0000");
						}
					}
					else
					{
						tpl_addVar(vars, TPLADD, "CLIENTCAID", "0000");
						tpl_addVar(vars, TPLADD, "CLIENTPROVID", "000000");
						tpl_addVar(vars, TPLADD, "CLIENTSRVID", "0000");
						tpl_addVar(vars, TPLADD, "CURRENTPICON", "");
						tpl_addVar(vars, TPLADD, "CLIENTSRVPROVIDER", "");
						tpl_addVar(vars, TPLADD, "CLIENTSRVNAME", "");
						tpl_addVar(vars, TPLADD, "CLIENTSRVTYPE", "");
						tpl_addVar(vars, TPLADD, "CLIENTSRVDESCRIPTION", "");
						tpl_addVar(vars, TPLADD, "CLIENTLBVALUE", "");
						tpl_addVar(vars, TPLADD, "CLIENTTIMEONCHANNEL", "");
					}

					if(!apicall)
					{
						tpl_addVar(vars, TPLADD, "CLIENTIDLESECS", sec2timeformat(vars, isec));

						if((cl->typ != 'p' && cl->typ != 'r') || cl->reader->card_status == CARD_INSERTED)
							{ tpl_addVar(vars, TPLADD, "CLIENTIDLESECSCLASS", "idlesec_normal"); }
						else
							{ tpl_addVar(vars, TPLADD, "CLIENTIDLESECSCLASS", "idlesec_alert"); }
					}
					else
					{
						tpl_printf(vars, TPLADD, "CLIENTIDLESECS", "%d", isec);
					}

					if(con == 2) { tpl_addVar(vars, TPLADD, "CLIENTCON", "Duplicate"); }
					else if(con == 1) { tpl_addVar(vars, TPLADD, "CLIENTCON", "Sleep"); }
					else
					{
						struct s_reader *rdr = cl->reader;
						char *txt = "OK";
#ifdef MODULE_GBOX
						char gbx_txt[45];
#endif
						if(!rdr && (cl->typ == 'r' || cl->typ == 'p')) { txt = "UNKNOWN"; }

						else if(cl->typ == 'r' || cl->typ == 'p')  //reader or proxy
						{
#ifdef WITH_LB
							if(rdr->lbvalue)
							{
								tpl_printf(vars, TPLADD, "LBLRPSTRVALUE", "%d", rdr->lbvalue);
							}
							else
							{
								tpl_addVar(vars, TPLADD, "LBLRPSTRVALUE", "no data");
							}
							tpl_addVar(vars, TPLADD, "LBLRPVALUE", xml_encode(vars, rdr->label));
							tpl_addVar(vars, TPLADD, "LBLRPVALUEENC", urlencode(vars, rdr->label));
							tpl_addVar(vars, TPLADD, "CLIENTLBVALUE", tpl_getTpl(vars, "CLIENTLBLVALUERP"));
#else
							tpl_addVar(vars, TPLADD, "CLIENTLBVALUE", tpl_getVar(vars, "LBLRPSTRVALUE"));
#endif
							switch(rdr->card_status)
							{
							case NO_CARD:
								if(rdr->typ == R_GBOX)
									{ txt = "ONL"; }
								else
									{ txt = "OFF"; }
								break;
							case UNKNOWN:
								txt = "UNKNOWN";
								break;
							case READER_DEVICE_ERROR:
								txt = "READER DEVICE ERROR";
								break;
							case CARD_NEED_INIT:
								if(rdr->typ == R_GBOX)
									{ txt = "OFFLINE"; }
#ifdef CS_CACHEEX
								else if (cl->reader->cacheex.mode > 0)
									{ txt = "CCcam CacheEX"; }
#endif
								else
									{ txt = "NEEDINIT"; }
								break;
							case CARD_INSERTED:
								if(cl->typ == 'p')
									{
										if(rdr->typ == R_GBOX)
											{ txt = "ONL"; }
										else
											{ txt = "CONNECTED"; }
									}
								else
									{ txt = "CARDOK"; }
								break;
							case CARD_FAILURE:
								txt = "ERROR";
								break;
							default:
								txt = "UNDEF";
							}
#ifdef MODULE_GBOX
							if(rdr->typ == R_GBOX)
							{
								struct gbox_peer *peer = cl->gbox;
								if(peer)
								{
									memset(gbx_txt, 0, sizeof(gbx_txt));
									if(!strcmp(txt, "OFFLINE"))
									{
										snprintf(gbx_txt, sizeof(gbx_txt), "%s | ID: %04X", txt, peer->gbox.id);
									}
									else
									{
										snprintf(gbx_txt, sizeof(gbx_txt), "%s | crd: %d | ID: %04X", txt, gbox_count_peer_cards(peer->gbox.id), peer->gbox.id);
									}
									txt = gbx_txt;
								}
							}
#endif
						}

						tpl_addVar(vars, TPLADD, "CLIENTCON", txt);

						if(rdr && (cl->typ == 'r'))  //reader
						{
							if(rdr->ll_entitlements)
							{
								LL_ITER itr = ll_iter_create(rdr->ll_entitlements);
								S_ENTITLEMENT *ent;
								uint16_t total_ent = 0;
								uint16_t active_ent = 0;
								struct tm end_t;
								tpl_addVar(vars, TPLADD, "TMPSPAN", "<SPAN>");
								while((ent = ll_iter_next(&itr)))
								{
									total_ent++;
									if((ent->end > now) && (ent->type != 7))
									{
										if(active_ent)	{tpl_addVar(vars, TPLAPPEND, "TMPSPAN", "<BR><BR>");}
										active_ent++;
										localtime_r(&ent->end, &end_t);
										tpl_printf(vars, TPLAPPEND, "TMPSPAN", "%04X@%06X<BR>exp:%04d-%02d-%02d",
												   ent->caid, ent->provid,
												   end_t.tm_year + 1900, end_t.tm_mon + 1, end_t.tm_mday);
										tpl_printf(vars, TPLAPPEND, "ENTITLEMENTS", "%s{\"caid\":\"%04X\",\"provid\":\"%06X\",\"exp\":\"%04d-%02d-%02d\"}",
												active_ent > 1 ? ",": "",
												ent->caid, ent->provid,
												end_t.tm_year + 1900, end_t.tm_mon + 1, end_t.tm_mday);
									}
								}
								tpl_printf(vars, TPLADD, "TOTENTITLEMENTS", "%d", total_ent);
								if(((total_ent) && (active_ent == 0)) || (total_ent == 0))
								{
									tpl_addVar(vars, TPLAPPEND, "TMPSPAN", "No active entitlements found");
								}
								tpl_addVar(vars, TPLAPPEND, "TMPSPAN", "</SPAN>");
								if(active_ent)
								{
									tpl_printf(vars, TPLADD, "TMP", "(%d entitlement%s)", active_ent, (active_ent != 1) ? "s" : "");
								}
								else
								{
									tpl_addVar(vars, TPLADD, "TMP", "(no entitlements)");
								}
								tpl_addVar(vars, TPLADD, "ENTLABEL", urlencode(vars, cl->reader->label));
								tpl_addVar(vars, TPLADD, "ENTVALUE", active_ent > 0 ? "" : "1");
								if (!apicall) tpl_addVar(vars, TPLAPPEND, "CLIENTCON", tpl_getTpl(vars, "FOUNDENTITLEMENTS"));
							}
							else
							{
								tpl_addVar(vars, TPLADD, "ENTLABEL",  urlencode(vars, cl->reader->label));
								if (!apicall) tpl_addVar(vars, TPLAPPEND, "CLIENTCON", tpl_getTpl(vars, "NOENTITLEMENTS"));
							}
						}
#ifdef MODULE_CCCAM
						if(!apicall || apicall == 2)
						{
							if(rdr && (cl->typ == 'r' || cl->typ == 'p') && strncmp(proto, "cccam", 5) == 0 && rdr->tcp_connected && rdr->card_status != CARD_FAILURE)
							{
								struct cc_data *rcc = cl->cc;
								if(rcc)
								{
									LLIST *cards = rcc->cards;
									if(cards)
									{
										int32_t cnt = ll_count(cards);
										int32_t locals = rcc->num_hop1;
										if(!apicall)
										{
											tpl_printf(vars, TPLADD, "TMP", "(%d of %d card%s)", locals, cnt, (cnt > 1) ? "s" : "");
											tpl_printf(vars, TPLADD, "CCCOUNT", "%d", cnt);
											tpl_printf(vars, TPLADD, "CCCHOP1", "%d", rcc->num_hop1);
											tpl_printf(vars, TPLADD, "CCCHOP2", "%d", rcc->num_hop2);
											tpl_printf(vars, TPLADD, "CCCHOPX", "%d", rcc->num_hopx);
											tpl_printf(vars, TPLADD, "CCCCURR", "%d", cl->reader->currenthops);
											tpl_printf(vars, TPLADD, "CCCRES0", "%d", rcc->num_reshare0);
											tpl_printf(vars, TPLADD, "CCCRES1", "%d", rcc->num_reshare1);
											tpl_printf(vars, TPLADD, "CCCRES2", "%d", rcc->num_reshare2);
											tpl_printf(vars, TPLADD, "CCCRESX", "%d", rcc->num_resharex);
											tpl_addVar(vars, TPLADD, "TMPSPAN", tpl_getTpl(vars, "CCENTITLEMENTS"));
											tpl_addVar(vars, TPLADD, "CCCLABEL", urlencode(vars, cl->reader->label));
											tpl_addVar(vars, TPLADD, "CCCRESHARE", rcc->num_reshare0 > 0 ? "1" : "");
											tpl_addVar(vars, TPLADD, "CCCTMP", tpl_getVar(vars, "TMP"));
											tpl_addVar(vars, TPLADD, "CCCTMPSPAN", tpl_getVar(vars, "TMPSPAN"));
											tpl_addVar(vars, TPLAPPEND, "CLIENTCON", tpl_getTpl(vars, "CCENTITLETOOLTIP"));
										}
										if (apicall == 2)
										{
											tpl_addVar(vars, TPLADD, "READERNAMEENC", urlencode(vars, cl->reader->label));
											tpl_printf(vars, TPLADD, "ENTITLEMENTS", "{\"locals\":\"%d\",\"cccount\":\"%d\",\"ccchop1\":\"%d\",\"ccchop2\":\"%d\",\"ccchopx\":\"%d\",\"ccccurr\":\"%d\",\"cccres0\":\"%d\",\"cccres1\":\"%d\",\"cccres2\":\"%d\",\"cccresx\":\"%d\",\"cccreshare\":\"%s\"}",
													locals, cnt, rcc->num_hop1, rcc->num_hop2, rcc->num_hopx, cl->reader->currenthops,
													rcc->num_reshare0, rcc->num_reshare1, rcc->num_reshare2, rcc->num_resharex,
													rcc->num_reshare0 > 0 ? "1" : "");
										}
									cs_log_dbg(D_TRACE, "Reader %s has total %d local%s hop1 %d hopx %d from total of %d card%s", cl->reader->label, locals, (locals > 1) ? "s" : "", rcc->num_hop2, rcc->num_hopx, cnt, (cnt > 1) ? "s" : "");
									}
								}
							}
						}
#endif
					}
				}
			}

			if(!apicall)
			{
				// select right suborder
				if(cl->typ == 'c')
				{
					if(shown) { tpl_addVar(vars, TPLAPPEND, "CLIENTSTATUS", tpl_getTpl(vars, "CLIENTSTATUSBIT")); }
					if(cfg.http_hide_idle_clients != 1 && cfg.hideclient_to > 0)
					{
						tpl_printf(vars, TPLADD, "UCAC", "%d", user_count_active);
						tpl_printf(vars, TPLADD, "CFGH", "%d", cfg.hideclient_to);
						tpl_addVar(vars, TPLADD, "CHEADADD", tpl_getTpl(vars, "CLIENTHEADLINEADD"));
					}

					tpl_printf(vars, TPLADD, "UCS", "%d", user_count_shown);
					tpl_printf(vars, TPLADD, "UCA", "%d", user_count_all);
					tpl_addVar(vars, TPLADD, "HIDEIDLE", "5");
					tpl_addVar(vars, TPLADD, "SHOWHIDDEN", "User");
					tpl_addVar(vars, TPLADD, "XHEAD", tpl_getTpl(vars, "CLIENTHEADLINE"));
					tpl_addVar(vars, TPLADD, "CLIENTOPTIONADD", tpl_getTpl(vars, "CLIENTHEADLINEBIT"));
					tpl_addVar(vars, TPLADD, "CLIENTHEADLINE", tpl_getTpl(vars, "STATUSHEADLINE"));
					tpl_addVar(vars, TPLADD, "CLIENTOPTIONADD", "");
				}
				else if(cl->typ == 'r')
				{
					if(shown)
					{
						tpl_addVar(vars, TPLAPPEND, "READERSTATUS", tpl_getTpl(vars, "CLIENTSTATUSBIT"));
					}

					tpl_printf(vars, TPLADD, "RCC", "%d", reader_count_conn);
					tpl_printf(vars, TPLADD, "RCA", "%d", reader_count_all);

					if(reader_count_off)
					{
						tpl_printf(vars, TPLADD, "RCO", "%d", reader_count_all-reader_count_off);
						tpl_addVar(vars, TPLADD, "RHEADADD", tpl_getTpl(vars, "CLIENTRHEADLINEADD"));
					}

					tpl_addVar(vars, TPLADD, "HIDEIDLE", "3");
					tpl_addVar(vars, TPLADD, "SHOWHIDDEN", "Reader");
					tpl_addVar(vars, TPLADD, "XHEAD", tpl_getTpl(vars, "CLIENTRHEADLINE"));
					tpl_addVar(vars, TPLADD, "READERHEADLINE", tpl_getTpl(vars, "STATUSHEADLINE"));
				}
				else if(cl->typ == 'p')
				{
					if(shown)
					{
						tpl_addVar(vars, TPLAPPEND, "PROXYSTATUS", tpl_getTpl(vars, "CLIENTSTATUSBIT"));
					}

					tpl_printf(vars, TPLADD, "PCC", "%d", proxy_count_conn);
					tpl_printf(vars, TPLADD, "PCA", "%d", proxy_count_all);

					if(proxy_count_off)
					{
						tpl_printf(vars, TPLADD, "PCO", "%d", proxy_count_all-proxy_count_off);
						tpl_addVar(vars, TPLADD, "PHEADADD", tpl_getTpl(vars, "CLIENTPHEADLINEADD"));
					}

					tpl_addVar(vars, TPLADD, "HIDEIDLE", "4");
					tpl_addVar(vars, TPLADD, "SHOWHIDDEN", "Proxy");
					tpl_addVar(vars, TPLADD, "XHEAD", tpl_getTpl(vars, "CLIENTPHEADLINE"));
					tpl_addVar(vars, TPLADD, "PROXYHEADLINE", tpl_getTpl(vars, "STATUSHEADLINE"));
				}
				else if(cl->typ == 'm' || cl->typ == 's' || cl->typ == 'h')
				{
					if(shown)
					{
						tpl_addVar(vars, TPLAPPEND, "SERVERSTATUS", tpl_getTpl(vars, "CLIENTSTATUSBIT"));
					}

					tpl_addVar(vars, TPLADD, "HIDEIDLE", "2");
					tpl_addVar(vars, TPLADD, "SHOWHIDDEN", "Server");

					if(cl->typ == 's' || cl->typ == 'h')
					{
						tpl_printf(vars, TPLADD, "SCS", "%d", server_count_shown);
						tpl_printf(vars, TPLADD, "SCA", "%d", server_count_all);
						tpl_addVar(vars, TPLADD, "XHEAD", tpl_getTpl(vars, "CLIENTSHEADLINE"));

						if(shown || cl->wihidden)
						{
							tpl_addVar(vars, TPLADD, "SERVERHEADLINE", tpl_getTpl(vars, "STATUSHEADLINE"));
						}
					}
					else
					{
						tpl_addVar(vars, TPLADD, "SHOWHIDDENADD", " & Monitors");
						tpl_printf(vars, TPLADD, "MCS", "%d", monitor_count_shown);
						tpl_printf(vars, TPLADD, "MCA", "%d", monitor_count_all);
						tpl_addVar(vars, TPLADD, "MHEADADD", tpl_getTpl(vars, "CLIENTMHEADLINE"));
						tpl_addVar(vars, TPLADD, "XHEAD", tpl_getTpl(vars, "CLIENTSHEADLINE"));
						tpl_addVar(vars, TPLADD, "SERVERHEADLINE", tpl_getTpl(vars, "STATUSHEADLINE"));
						tpl_addVar(vars, TPLADD, "SHOWHIDDENADD", "");
					}
				}
			}
			else
			{
				if(shown)
				{
					if(apicall == 1)
					{
						tpl_addVar(vars, TPLAPPEND, "APISTATUSBITS", tpl_getTpl(vars, "APISTATUSBIT"));
					}

					if(apicall == 2)
					{
						tpl_addVar(vars, TPLADD, "JSONDELIMITER", delimiter?",":"");
						// Keep the previous placeholder available to external status templates.
						tpl_addVar(vars, TPLADD, "JSONARRAYDELIMITER", delimiter?",":"");
						tpl_addVar(vars, TPLAPPEND, "JSONSTATUSBITS", tpl_getTpl(vars, "JSONSTATUSBIT"));
						delimiter++;
					}
				}
			}

#ifdef CS_CACHEEX
		}
#endif

	}

	LL_ITER itr = ll_iter_create(configured_readers);
	struct s_reader *rdrr;
	while((rdrr = ll_iter_next(&itr)))
	{
		if(rdrr->label[0] && rdrr->typ)
		{
			total_readers += 1;

			if(rdrr->enable) { active_readers += 1; }
			else { disabled_readers += 1; }

			if(rdrr->tcp_connected) { connected_readers += 1; }
		}
	}

	cs_readunlock(__func__, &clientlist_lock);
	cs_readunlock(__func__, &readerlist_lock);

	uint8_t is_touch = 0;
	if(config_enabled(TOUCH) && streq(tpl_getVar(vars, "SUBDIR"), TOUCH_SUBDIR))
	{is_touch=1;}

	if(cfg.http_status_log || (apicall == 1 && strcmp(getParam(params, "appendlog"), "1") == 0) || is_touch)
	{
		if(cfg.loghistorylines && log_history)
		{
			LL_ITER it = ll_iter_create(log_history);
			struct s_log_history *hist;

			while((hist = (struct s_log_history*)ll_iter_next(&it)))
			{
				char p_usr[32];
				size_t pos1 = strcspn(hist->txt, "\t") + 1;
				cs_strncpy(p_usr, hist->txt , pos1 > sizeof(p_usr) ? sizeof(p_usr) : pos1);

				char *p_txt = hist->txt + pos1;

				if(!apicall)
				{
					if(p_txt[0]) tpl_printf(vars, TPLAPPEND, "LOGHISTORY","\t\t<SPAN CLASS=\"%s\">%s\t\t</SPAN><BR>\n", xml_encode(vars, p_usr), xml_encode(vars, p_txt));
				}
				else
				{
					webif_append_cdata(vars, "LOGHISTORY", p_txt);
				}
			}
		}
		else
		{
			tpl_addVar(vars, TPLADD, "LOGHISTORY", "loghistorylines is set to 0 in your configuration");
		}
	}

#ifdef CS_CACHEEX
	char *getting = "<IMG SRC=\"image?i=ICARRL\" ALT=\"Getting\">";
	char *pushing = "<IMG SRC=\"image?i=ICARRR\" ALT=\"Pushing\">";

	float cachesum = first_client ? first_client->cwcacheexgot : 1;
	if(cachesum < 1)
	{
		cachesum = 1;
	}
	tpl_printf(vars, TPLADD, "TOTAL_CACHEXPUSH", "%d", first_client ? first_client->cwcacheexpush : 0);
	tpl_addVar(vars, TPLADD, "TOTAL_CACHEXPUSH_IMG", pushing);
	tpl_printf(vars, TPLADD, "TOTAL_CACHEXGOT", "%d", first_client ? first_client->cwcacheexgot : 0);
	tpl_addVar(vars, TPLADD, "TOTAL_CACHEXGOT_IMG", getting);
	tpl_printf(vars, TPLADD, "TOTAL_CACHEXHIT", "%d", first_client ? first_client->cwcacheexhit : 0);
	tpl_printf(vars, TPLADD, "TOTAL_CACHESIZE", "%d", cache_size());
#ifdef CS_CACHEEX_AIO
	tpl_printf(vars, TPLADD, "TOTAL_CACHESIZE_LG", "%u", cache_size_lg());
#endif
	tpl_printf(vars, TPLADD, "REL_CACHEXHIT", "%.2f", (first_client ? first_client->cwcacheexhit : 0) * 100 / cachesum);
	tpl_addVar(vars, TPLADD, "CACHEEXSTATS", tpl_getTpl(vars, "STATUSCACHEX"));
#endif
	//User info
	struct s_auth *account;
	int32_t total_users = 0;
	int32_t disabled_users = 0;
	int32_t expired_users = 0;
	int32_t expired_or_disabled_users = 0;
	int32_t connected_users = 0;
	int32_t online_users = 0;

	for(account = cfg.account; (account); account = account->next)
	{
		total_users++;
		if(account->expirationdate && account->expirationdate < now)
		{
			expired_users++;
		}
		if(account->disabled != 0)
		{
			disabled_users++;
		}
		if((account->expirationdate && account->expirationdate < now)||account->disabled != 0)
		{
			expired_or_disabled_users++;
		}
		int32_t latestactivity = 0;
		struct s_client *latestclient = NULL;
		cs_readlock(__func__, &clientlist_lock);
		for(cl = first_client->next; cl ; cl = cl->next)
		{
			if(cl->account && !strcmp(cl->account->usr, account->usr))
			{
				if(cl->lastecm > latestactivity || cl->login > latestactivity)
				{
					if(cl->lastecm > cl->login) { latestactivity = cl->lastecm; }
					else { latestactivity = cl->login; }
					latestclient = cl;
				}
			}
		}

		if(latestclient != NULL)
		{
			connected_users++;

			if(latestactivity > 0)
			{
				if((now - latestactivity) < cfg.hideclient_to)
				{
					if(latestclient->cwfound + latestclient->cwnot + latestclient->cwcache > 0)
					{
						online_users++;
					}
				}
			}
		}
		cs_readunlock(__func__, &clientlist_lock);
	}
	tpl_printf(vars, TPLADD, "TOTAL_USERS", "%d", total_users);
	tpl_printf(vars, TPLADD, "TOTAL_ACTIVE", "%d", total_users - expired_or_disabled_users);
	tpl_printf(vars, TPLADD, "TOTAL_EXPIRED", "%d", expired_users);
	tpl_printf(vars, TPLADD, "TOTAL_DISABLED", "%d", disabled_users);
	tpl_printf(vars, TPLADD, "TOTAL_ONLINE", "%d", online_users);
	tpl_printf(vars, TPLADD, "TOTAL_CONNECTED", "%d", connected_users);

	tpl_printf(vars, TPLADD, "TOTAL_READERS", "%d", total_readers);
	tpl_printf(vars, TPLADD, "TOTAL_DISABLED_READERS", "%d", disabled_readers);
	tpl_printf(vars, TPLADD, "TOTAL_ACTIVE_READERS", "%d", active_readers);
	tpl_printf(vars, TPLADD, "TOTAL_CONNECTED_READERS", "%d", connected_readers);

	//CM info
	set_ecm_info(vars);

	//copy struct to p_stat_old for cpu_usage calculation
	p_stat_old = p_stat_cur;

/*
	* check_available Bit mapping
	* mem	0 total, 1 used & free, 2 buff, cached & free incl. buff, 3 share
	* swap	4 total, 5 used & free,
	* proc	6 count
	* cpu	7 load
	* ncam	8 vsize & rssize, 9 cpu user, 10 cpu sys, 11 cpu sum, 12 cpu refreshtime
	* unused 13 - 15
*/
	//Memory-CPU Info for linux based systems
#if defined(__linux__)
	//get actual stats
	if(!get_stats_linux(getpid(),&p_stat_cur)){
		if(p_stat_old.cpu_total_time != 0){
			calc_cpu_usage_pct(&p_stat_cur, &p_stat_old);
		}
	}
	else{
		//something went wrong, so fill with "N/A"
		p_stat_cur.check_available = 65535;
	}
#else // if not linux, fill with "N/A" but probably in future gets filled also for other platforms
	p_stat_cur.check_available = 65535;
#endif
	set_status_info(vars, p_stat_cur);

	if(cfg.http_showmeminfo || cfg.http_showuserinfo || cfg.http_showreaderinfo || cfg.http_showloadinfo || cfg.http_showecminfo || (cfg.http_showcacheexinfo  && config_enabled(CS_CACHEEX))){
		tpl_addVar(vars, TPLADD, "DISPLAYINFO", "visible");
	}
	else{
		tpl_addVar(vars, TPLADD, "DISPLAYINFO", "hidden");
	}

	tpl_addVar(vars, TPLADD, "DISPLAYSYSINFO", cfg.http_showmeminfo ? "visible" : "hidden");
	tpl_addVar(vars, TPLADD, "DISPLAYUSERINFO", cfg.http_showuserinfo ? "visible" : "hidden");
	tpl_addVar(vars, TPLADD, "DISPLAYREADERINFO", cfg.http_showreaderinfo ? "visible" : "hidden");
	tpl_addVar(vars, TPLADD, "DISPLAYLOADINFO", cfg.http_showloadinfo ?"visible" : "hidden");
	tpl_addVar(vars, TPLADD, "DISPLAYECMINFO", cfg.http_showecminfo ? "visible" : "hidden");
	tpl_addVar(vars, TPLADD, "DISPLAYECMINFO_READERS", cfg.http_showecminfo ? "visible" : "hidden");

	if(!apicall && cfg.http_showcacheexinfo == 1 && config_enabled(CS_CACHEEX))
	{
		if(config_enabled(CS_CACHEEX_AIO))
		{
			tpl_addVar(vars, TPLADD, "DISPLAYCACHEEXAIOINFO", "visible");
			tpl_addVar(vars, TPLADD, "STATUSCACHEEXINFOBIT", tpl_getTpl(vars, "CACHEEXAIOINFOBIT"));
		}
		else
		{
			tpl_addVar(vars, TPLADD, "DISPLAYCACHEEXINFO", "visible");
			tpl_addVar(vars, TPLADD, "STATUSCACHEEXINFOBIT", tpl_getTpl(vars, "CACHEEXINFOBIT"));
		}
	}

#ifdef WITH_DEBUG
	if(cfg.http_status_log || is_touch)
	{
		// Debuglevel Selector
		int32_t i, lvl;
		for(i = 0; i < MAX_DEBUG_LEVELS; i++)
		{
			lvl = 1 << i;
			tpl_printf(vars, TPLADD, "TMPC", "DCLASS%d", lvl);
			tpl_printf(vars, TPLADD, "TMPV", "DEBUGVAL%d", lvl);
			if(cs_dblevel & lvl)
			{
				tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMPC"), "debugls");
				tpl_printf(vars, TPLADD, tpl_getVar(vars, "TMPV"), "%d", cs_dblevel - lvl);
			}
			else
			{
				tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMPC"), "debugl");
				tpl_printf(vars, TPLADD, tpl_getVar(vars, "TMPV"), "%d", cs_dblevel + lvl);
			}
		}

		if(cs_dblevel == D_ALL_DUMP)
			{ tpl_addVar(vars, TPLADD, "DCLASS65535", "debugls"); }
		else
			{ tpl_addVar(vars, TPLADD, "DCLASS65535", "debugl"); }

		tpl_addVar(vars, TPLADD, "NEXTPAGE", "status.html");
		tpl_addVar(vars, TPLADD, "DCLASS", "debugl"); //default
		tpl_printf(vars, TPLADD, "ACTDEBUG", "%d", cs_dblevel);
		tpl_addVar(vars, TPLADD, "SDEBUG", tpl_getTpl(vars, "DEBUGSELECT"));
	}
#endif

	if(cfg.http_status_log || is_touch)
		tpl_addVar(vars, TPLADDONCE, "LOG_HISTORY", tpl_getTpl(vars, "LOGHISTORYBIT"));

	if(apicall)
	{
		if(apicall == 1)
		{ return tpl_getTpl(vars, "APISTATUS"); }
		if(apicall == 2)
		{
			tpl_printf(vars, TPLADD, "UCS", "%d", user_count_shown);
			tpl_printf(vars, TPLADD, "UCA", "%d", user_count_all);
			if(cfg.http_hide_idle_clients != 1 && cfg.hideclient_to > 0){
				tpl_printf(vars, TPLADD, "UCAC", "%d", user_count_active);
			}
			tpl_printf(vars, TPLADD, "CFGH", "%d", cfg.hideclient_to);
			tpl_printf(vars, TPLADD, "MCS", "%d", monitor_count_shown);
			tpl_printf(vars, TPLADD, "MCA", "%d", monitor_count_all);
			tpl_printf(vars, TPLADD, "SCS", "%d", server_count_shown);
			tpl_printf(vars, TPLADD, "SCH", "%d", server_count_hidden);
			tpl_printf(vars, TPLADD, "SCA", "%d", server_count_all);
			tpl_printf(vars, TPLADD, "RCC", "%d", reader_count_conn);
			tpl_printf(vars, TPLADD, "RCO", "%d", reader_count_off);
			tpl_printf(vars, TPLADD, "RCA", "%d", reader_count_all);
			tpl_printf(vars, TPLADD, "PCC", "%d", proxy_count_conn);
			tpl_printf(vars, TPLADD, "PCO", "%d", proxy_count_off);
			tpl_printf(vars, TPLADD, "PCA", "%d", proxy_count_all);
			tpl_printf(vars, TPLADD, "PICONENABLED", "%d", cfg.http_showpicons?1:0);
			tpl_printf(vars, TPLADD, "SRVIDFILE", "%s", use_srvid2 ? "ncam.srvid2" : "ncam.srvid");
			return tpl_getTpl(vars, "JSONSTATUS");
		}
	}

	if(is_touch)
		{ return tpl_getTpl(vars, "TOUCH_STATUS"); }
	else
		{ return tpl_getTpl(vars, "STATUS"); }
}

static char *send_ncam_services(struct templatevars * vars, struct uriparams * params);

static char *send_ncam_services_edit(struct templatevars * vars, struct uriparams * params)
{
	struct s_sidtab *sidtab, *ptr;
	char label[sizeof(cfg.sidtab->label)];
	int32_t i, sidtab_count;

	setActiveMenu(vars, MNU_SERVICES);

	cs_strncpy(label, strtolower(getParam(params, "service")), sizeof(label));
	for(sidtab = cfg.sidtab; sidtab != NULL && strcmp(label, sidtab->label) != 0; sidtab = sidtab->next) { ; }

	if(sidtab == NULL)
	{
		const char *req_action = getParam(params, "action");
		if(strcmp(req_action, "Add") != 0 && strcmp(req_action, "Save") != 0)
		{
			tpl_addMsg(vars, "Service does not exist!");
			return send_ncam_services(vars, params);
		}
		if(webif_deny_readonly(vars))
		{
#ifdef CS_CACHEEX_AIO
			return tpl_getTpl(vars, "SERVICEEDITAIO");
#else
			return tpl_getTpl(vars, "SERVICEEDIT");
#endif
		}
		sidtab_count = 0;
		for(ptr = cfg.sidtab; ptr != NULL; ptr = ptr->next)
		{
			sidtab_count++;
		}

		if(sidtab_count >= MAX_SIDBITS)
		{
			cs_log("webif: cannot add service '%s' (limit %d reached)", label[0] ? label : "<new>", MAX_SIDBITS);
			tpl_addMsg(vars, "Maximum number of services reached");
			tpl_addMsg(vars, "No new service can be added");
			return send_ncam_services(vars, params);
		}

		i = 1;
		while(cs_strlen(label) < 1)
		{
			snprintf(label, sizeof(label) / sizeof(char) - 1, "newservice%d", i);
			for(sidtab = cfg.sidtab; sidtab != NULL && strcmp(label, sidtab->label) != 0; sidtab = sidtab->next) { ; }
			if(sidtab != NULL) { label[0] = '\0'; }
			++i;
		}
		if(!cs_malloc(&sidtab, sizeof(struct s_sidtab))) { return "0"; }

		if(cfg.sidtab == NULL) { cfg.sidtab = sidtab; }
		else
		{
			for(ptr = cfg.sidtab; ptr != NULL && ptr->next != NULL; ptr = ptr->next) { ; }
			ptr->next = sidtab;
		}
		cs_strncpy((char *)sidtab->label, label, sizeof(sidtab->label));
		++cfg_sidtab_generation;
		tpl_addMsg(vars, "New service has been added");
		// Adding is uncritical as the new service is appended to sidtabs.ok/sidtabs.no and accounts/clients/readers have zeros there
		if(write_services() != 0) { tpl_addMsg(vars, "Writing services to disk failed!"); }
	}

	if(strcmp(getParam(params, "action"), "Save") == 0 && !webif_deny_readonly(vars))
	{
		for(i = 0; i < (*params).paramcount; i++)
		{
			if((strcmp((*params).params[i], "action")) && (strcmp((*params).params[i], "service")))
			{
				chk_sidtab((*params).params[i], (*params).values[i], sidtab);
			}
		}
		++cfg_sidtab_generation;
		tpl_addMsg(vars, "Services updated");
		// We don't need any refresh here as accounts/clients/readers sidtabs.ok/sidtabs.no are unaffected!
		if(write_services() != 0) { tpl_addMsg(vars, "Write Config failed!"); }

		for(sidtab = cfg.sidtab; sidtab != NULL && strcmp(label, sidtab->label) != 0; sidtab = sidtab->next) { ; }
	}

	if(sidtab)
	{
		tpl_addVar(vars, TPLADD, "LABEL", xml_encode(vars, sidtab->label));
		tpl_addVar(vars, TPLADD, "LABELENC", urlencode(vars, sidtab->label));
#ifdef CS_CACHEEX_AIO
		tpl_addVar(vars, TPLADD, "NWCHECKED", (sidtab->no_wait_time == 1) ? "checked" : "" );
		tpl_addVar(vars, TPLADD, "LGOECHECKED", (sidtab->lg_only_exception == 1) ? "checked" : "" );
#endif
		for(i = 0; i < sidtab->num_caid; i++)
		{
			if(i == 0) { tpl_printf(vars, TPLADD, "CAIDS", "%04X", sidtab->caid[i]); }
			else { tpl_printf(vars, TPLAPPEND, "CAIDS", ",%04X", sidtab->caid[i]); }
		}
		for(i = 0; i < sidtab->num_provid; i++)
		{
			if(i == 0) { tpl_printf(vars, TPLADD, "PROVIDS", "%06X", sidtab->provid[i]); }
			else { tpl_printf(vars, TPLAPPEND, "PROVIDS", ",%06X", sidtab->provid[i]); }
		}
		for(i = 0; i < sidtab->num_srvid; i++)
		{
			if(i == 0) { tpl_printf(vars, TPLADD, "SRVIDS", "%04X", sidtab->srvid[i]); }
			else { tpl_printf(vars, TPLAPPEND, "SRVIDS", ",%04X", sidtab->srvid[i]); }
		}
	}
	return tpl_getTpl(vars, "SERVICEEDIT");
}

static void delete_from_SIDTABBITS(SIDTABBITS * orgsidtab, int32_t position, int32_t sidtablength)
{
	if(*orgsidtab)
	{
		int32_t i;
		SIDTABBITS newsidtab = 0;
		int32_t max_pos = (position < MAX_SIDBITS) ? position : MAX_SIDBITS;
		int32_t max_len = (sidtablength < MAX_SIDBITS - 1) ? sidtablength : (MAX_SIDBITS - 1);
		for(i = 0; i < max_pos; ++i)
		{
			if(*orgsidtab & ((SIDTABBITS)1 << i))
				{ newsidtab |= ((SIDTABBITS)1 << i); }
		}
		for(; i < max_len; ++i)
		{
			if(*orgsidtab & ((SIDTABBITS)1 << (i + 1)))
				{ newsidtab |= ((SIDTABBITS)1 << i); }
		}
		*orgsidtab = newsidtab;
	}
}

static char *send_ncam_services(struct templatevars * vars, struct uriparams * params)
{
	struct s_sidtab *sidtab;
	char *service = getParam(params, "service");
	char channame[CS_SERVICENAME_SIZE];
	int32_t i, counter = 0;

	setActiveMenu(vars, MNU_SERVICES);

	if(strcmp(getParam(params, "action"), "delete") == 0)
	{
		if(cfg.http_readonly)
		{
			tpl_addMsg(vars, "Sorry, Webif is in readonly mode. No deletion will be made!");
		}
		else
		{
			struct s_sidtab *sidtab_prev = NULL;
			int32_t sidtablength = -1;
			int32_t position = 0;

			// Calculate sidtablength before deletion so that updating sidtabs is faster
			for(sidtab = cfg.sidtab; sidtab; sidtab = sidtab->next)
				{ ++sidtablength; }

			for(sidtab = cfg.sidtab; sidtab; sidtab = sidtab->next)
			{
				if(strcmp(sidtab->label, service) == 0)
				{
					struct s_auth *account;
					struct s_client *cl;
					struct s_reader *rdr;

					if(!sidtab_prev)
						{ cfg.sidtab = sidtab->next; }
					else
						{ sidtab_prev->next = sidtab->next; }

					for(account = cfg.account; (account); account = account->next)
					{
						delete_from_SIDTABBITS(&account->sidtabs.ok, position, sidtablength);
						delete_from_SIDTABBITS(&account->sidtabs.no, position, sidtablength);

						cs_readlock(__func__, &clientlist_lock);
						for(cl = first_client->next; cl ; cl = cl->next)
						{
							if(account == cl->account)
							{
								cl->sidtabs.ok = account->sidtabs.ok;
								cl->sidtabs.no = account->sidtabs.no;
							}
						}
						cs_readunlock(__func__, &clientlist_lock);
					}

					cs_readlock(__func__, &readerlist_lock);
					LL_ITER itr = ll_iter_create(configured_readers);
					while((rdr = ll_iter_next(&itr)))
					{
						delete_from_SIDTABBITS(&rdr->sidtabs.ok, position, sidtablength);
						delete_from_SIDTABBITS(&rdr->sidtabs.no, position, sidtablength);
						delete_from_SIDTABBITS(&rdr->lb_sidtabs.ok, position, sidtablength);
					}
					cs_readunlock(__func__, &readerlist_lock);
					free_sidtab(sidtab);
					++counter;
					break;
				}
				sidtab_prev = sidtab;
				position++;
			}
			if(counter > 0)
			{
				++cfg_sidtab_generation;
				tpl_addMsg(vars, "Service has been deleted!");
				if(write_services() != 0) { tpl_addMsg(vars, "Writing services to disk failed!"); }
			}
			else { tpl_addMsg(vars, "Sorry but the specified service doesn't exist. No deletion will be made!"); }
		}
	}

	sidtab = cfg.sidtab;
	// Show List
	counter = 0;
	while(sidtab != NULL)
	{
		tpl_addVar(vars, TPLADD, "SID", "");
		tpl_printf(vars, TPLADD, "SERVICENUM", "%d", counter + 1);
		if((strcmp(getParam(params, "service"), sidtab->label) == 0) && (strcmp(getParam(params, "action"), "list") == 0))
		{
			tpl_addVar(vars, TPLADD, "SIDCLASS", "sidlist");
			tpl_addVar(vars, TPLAPPEND, "SID", "<DIV CLASS=\"sidlistclose\"><A HREF=\"services.html\">X</A></DIV>");
			for(i = 0; i < sidtab->num_srvid; i++)
			{
				tpl_printf(vars, TPLAPPEND, "SID", "%04X : %s<BR>", sidtab->srvid[i],
					xml_encode(vars, get_servicename(cur_client(), sidtab->srvid[i], sidtab->num_provid ? sidtab->provid[0] : 0,
					sidtab->num_caid ? sidtab->caid[0] : 0, channame, sizeof(channame))));
			}
		}
		else
		{
			tpl_addVar(vars, TPLADD, "SIDCLASS", "");
			tpl_printf(vars, TPLADD, "SID", "<A HREF=\"services.html?service=%s&amp;action=list\">Show Services</A>", urlencode(vars, sidtab->label));
		}
		tpl_addVar(vars, TPLADD, "LABELENC", urlencode(vars, sidtab->label));
		tpl_addVar(vars, TPLADD, "LABEL", xml_encode(vars, sidtab->label));
		tpl_addVar(vars, TPLADD, "SIDLIST", tpl_getTpl(vars, "SERVICECONFIGSIDBIT"));

		tpl_addVar(vars, TPLAPPEND, "SERVICETABS", tpl_getTpl(vars, "SERVICECONFIGLISTBIT"));
		sidtab = sidtab->next;
		counter++;
	}
	if(counter > MAX_SIDBITS)
	{
		cs_log("webif: configured services exceed limit (%d > %d)", counter, MAX_SIDBITS);
		tpl_addMsg(vars, "Configured services exceed maximum and should be reduced");
	}
	if(counter >= MAX_SIDBITS)
	{
		tpl_addVar(vars, TPLADD, "BTNDISABLED", "DISABLED");
		tpl_addMsg(vars, "Maximum Number of Services is reached");
	}
	return tpl_getTpl(vars, "SERVICECONFIGLIST");
}

static char *send_ncam_savetpls(struct templatevars * vars, FILE * f, char *extraheader)
{
	if(cfg.http_readonly)
	{
		send_error(f, 403, "Forbidden", extraheader, "WebIf is in readonly mode.", 0);
		return "1";
	}
	if(cfg.http_tpl)
	{
		tpl_printf(vars, TPLADD, "CNT", "%d", tpl_saveIncludedTpls(cfg.http_tpl));
		tpl_addVar(vars, TPLADD, "PATH", cfg.http_tpl);
	}
	else { tpl_addVar(vars, TPLADD, "CNT", "0"); }
	return tpl_getTpl(vars, "SAVETEMPLATES");
}

static char *send_ncam_shutdown(struct templatevars * vars, FILE * f, struct uriparams * params, int8_t apicall, int8_t *keepalive, char *extraheader)
{
	if(!apicall) { setActiveMenu(vars, MNU_SHUTDOWN); }
	char *action = strtolower(getParam(params, "action"));
	if(strcmp(action, "shutdown") == 0 || strcmp(action, "restart") == 0)
	{
		if(cfg.http_readonly)
		{
			if(apicall)
			{
				tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "webif readonly mode");
				return tpl_getTpl(vars, "APIERROR");
			}
			send_error(f, 403, "Forbidden", extraheader, "WebIf is in readonly mode.", 0);
			return "1";
		}
	}
	if(strcmp(action, "shutdown") == 0)
	{
		*keepalive = 0;
		if(!apicall)
		{
			char *CSS = tpl_getUnparsedTpl("CSS", 1, "");
			tpl_addVar(vars, TPLADD, "STYLESHEET", CSS);
			NULLFREE(CSS);
			tpl_printf(vars, TPLADD, "REFRESHTIME", "%d", SHUTDOWNREFRESH);
			tpl_addVar(vars, TPLADD, "REFRESH", tpl_getTpl(vars, "REFRESH"));
			tpl_printf(vars, TPLADD, "SECONDS", "%d", SHUTDOWNREFRESH);
			char *result = tpl_getTpl(vars, "SHUTDOWN");
			send_headers(f, 200, "OK", extraheader, "text/html", 0, cs_strlen(result), NULL, 0);
			webif_write(result, f);
			cs_log("Shutdown requested by WebIF from %s", cs_inet_ntoa(GET_IP()));
		}
		else
		{
			tpl_addVar(vars, TPLADD, "APICONFIRMMESSAGE", "shutdown");
			cs_log("Shutdown requested by XMLApi from %s", cs_inet_ntoa(GET_IP()));
		}
		cs_exit_ncam();

		if(!apicall)
			{ return "1"; }
		else
			{ return tpl_getTpl(vars, "APICONFIRMATION"); }

	}
	else if(strcmp(action, "restart") == 0)
	{
		*keepalive = 0;
		if(!apicall)
		{
			char *CSS = tpl_getUnparsedTpl("CSS", 1, "");
			tpl_addVar(vars, TPLADD, "STYLESHEET", CSS);
			NULLFREE(CSS);
			tpl_addVar(vars, TPLADD, "REFRESHTIME", "5");
			tpl_addVar(vars, TPLADD, "REFRESH", tpl_getTpl(vars, "REFRESH"));
			tpl_addVar(vars, TPLADD, "SECONDS", "5");
			char *result = tpl_getTpl(vars, "SHUTDOWN");
			send_headers(f, 200, "OK", extraheader, "text/html", 0, cs_strlen(result), NULL, 0);
			webif_write(result, f);
			cs_log("Restart requested by WebIF from %s", cs_inet_ntoa(GET_IP()));
		}
		else
		{
			tpl_addVar(vars, TPLADD, "APICONFIRMMESSAGE", "restart");
			cs_log("Restart requested by XMLApi from %s", cs_inet_ntoa(GET_IP()));
		}
		cs_restart_ncam();

		if(!apicall)
			{ return "1"; }
		else
			{ return tpl_getTpl(vars, "APICONFIRMATION"); }

	}
	else
	{
		return tpl_getTpl(vars, "PRESHUTDOWN");
	}
}

#if !defined(__uClinux__)
#define WEBIF_SCRIPT_MAX_ARGS 32
#define WEBIF_SCRIPT_MAX_OUTPUT (64 * 1024)
#define WEBIF_SCRIPT_TIMEOUT_MS 30000
#define WEBIF_SCRIPT_KILL_GRACE_MS 2000

static int64_t webif_script_now_ms(void)
{
#ifdef CLOCK_MONOTONIC
	struct timespec ts;
	if(clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		{ return ((int64_t)ts.tv_sec * 1000) + (ts.tv_nsec / 1000000); }
#endif
	return (int64_t)time((time_t *)0) * 1000;
}

static void webif_script_kill(pid_t pid, int sig)
{
	if(kill(-pid, sig) != 0)
		{ kill(pid, sig); }
}

static int32_t webif_split_script_args(char *buf, char **argv, int32_t max_args)
{
	int32_t argc = 0;
	char *p = buf;

	while(*p)
	{
		while(*p && isspace((unsigned char)*p))
			{ p++; }
		if(!*p)
			{ break; }
		if(argc >= max_args)
			{ return -1; }

		char *dst = p;
		argv[argc++] = dst;

		while(*p && !isspace((unsigned char)*p))
		{
			if(*p == '\'' || *p == '"')
			{
				char quote = *p++;
				while(*p && *p != quote)
					{ *dst++ = *p++; }
				if(*p != quote)
					{ return -1; }
				p++;
			}
			else
			{
				*dst++ = *p++;
			}
		}

		if(*p)
			{ p++; }
		*dst = '\0';
	}

	argv[argc] = NULL;
	return argc;
}

static int32_t webif_run_script(struct templatevars *vars, const char *script_path, char *const argv[])
{
	int pipefd[2];
	long max_fd_long;
	int max_fd;
	if(pipe(pipefd) != 0)
		{ return -1; }

	max_fd_long = sysconf(_SC_OPEN_MAX);
	if(max_fd_long < 3 || max_fd_long > 65536)
		{ max_fd = 4096; }
	else
		{ max_fd = (int)max_fd_long; }

	pid_t pid = fork();
	if(pid < 0)
	{
		close(pipefd[0]);
		close(pipefd[1]);
		return -1;
	}

	if(pid == 0)
	{
		int fd, devnull;
		setpgid(0, 0);
		close(pipefd[0]);
		signal(SIGPIPE, SIG_DFL);
		devnull = open("/dev/null", O_RDONLY);
		if(devnull >= 0)
		{
			if(devnull != STDIN_FILENO)
			{
				dup2(devnull, STDIN_FILENO);
				close(devnull);
			}
		}
		if(dup2(pipefd[1], STDOUT_FILENO) < 0)
			{ _exit(127); }
		if(pipefd[1] != STDOUT_FILENO)
			{ close(pipefd[1]); }
		for(fd = 3; fd < max_fd; fd++)
			{ close(fd); }
		execv(script_path, argv);
		_exit(127);
	}

	close(pipefd[1]);
	{
		int flags = fcntl(pipefd[0], F_GETFL, 0);
		if(flags >= 0)
			{ fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK); }
	}

	char buf[1024];
	size_t total = 0;
	bool truncated = false;
	bool timed_out = false;
	int64_t deadline = webif_script_now_ms() + WEBIF_SCRIPT_TIMEOUT_MS;
	for(;;)
	{
		int64_t remaining = deadline - webif_script_now_ms();
		if(remaining <= 0 || exit_oscam)
		{
			timed_out = true;
			break;
		}
		struct pollfd pfd;
		pfd.fd = pipefd[0];
		pfd.events = POLLIN;
		pfd.revents = 0;
		int poll_ms = (remaining > 500) ? 500 : (int)remaining;
		int prc = poll(&pfd, 1, poll_ms);
		if(prc < 0)
		{
			if(errno == EINTR)
				{ continue; }
			break;
		}
		if(prc == 0)
			{ continue; }

		ssize_t n = read(pipefd[0], buf, sizeof(buf) - 1);
		if(n < 0)
		{
			if(errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
				{ continue; }
			break;
		}
		if(n == 0)
			{ break; }

		size_t chunk = (size_t)n;
		if(total + chunk > WEBIF_SCRIPT_MAX_OUTPUT)
		{
			chunk = WEBIF_SCRIPT_MAX_OUTPUT - total;
			truncated = true;
		}
		if(chunk > 0)
		{
			buf[chunk] = '\0';
			tpl_addVar(vars, TPLAPPEND, "SCRIPTRESULTOUT", xml_encode(vars, buf));
			total += chunk;
		}
		if(truncated)
		{
			tpl_addVar(vars, TPLAPPEND, "SCRIPTRESULTOUT", "\n[Output truncated]\n");
			break;
		}
	}
	close(pipefd[0]);

	int status = 0;
	pid_t wpid = 0;
	bool sent_term = false;
	int64_t wait_deadline = deadline;

	if(timed_out || truncated)
	{
		webif_script_kill(pid, SIGTERM);
		sent_term = true;
		wait_deadline = webif_script_now_ms() + WEBIF_SCRIPT_KILL_GRACE_MS;
	}

	for(;;)
	{
		wpid = waitpid(pid, &status, WNOHANG);
		if(wpid == pid || (wpid < 0 && errno != EINTR))
			{ break; }
		if(webif_script_now_ms() >= wait_deadline || exit_oscam)
		{
			if(!sent_term)
			{
				timed_out = true;
				webif_script_kill(pid, SIGTERM);
				sent_term = true;
				wait_deadline = webif_script_now_ms() + WEBIF_SCRIPT_KILL_GRACE_MS;
				continue;
			}
			webif_script_kill(pid, SIGKILL);
			do
			{
				wpid = waitpid(pid, &status, 0);
			}
			while(wpid < 0 && errno == EINTR);
			break;
		}
		cs_sleepms(20);
	}

	if(timed_out)
	{
		tpl_addVar(vars, TPLAPPEND, "SCRIPTRESULTOUT", "\n[Script timed out]\n");
		return -1;
	}
	if(wpid == pid && WIFEXITED(status))
		{ return WEXITSTATUS(status); }
	return -1;
}
#endif

static char *send_ncam_script(struct templatevars * vars, struct uriparams * params)
{
	setActiveMenu(vars, MNU_SCRIPT);
	tpl_printf(vars, TPLADD, "SCRIPTOPTIONS", "<option value=\"\">----select script----</option>\n");

	if(!cfg.http_readonly && cfg.http_script)
	{
		char *scriptname = getParam(params, "scriptname");
		bool script_found = false;
		struct dirent **namelist;
		int count, i;
		count = scandir(cfg.http_script, &namelist, 0, alphasort );
		if( count >= 0 )
		{
			for( i = 0 ; i < count; i++ )
			{
				if(is_ext(namelist[i]->d_name, ".script") || is_ext(namelist[i]->d_name, ".sh"))
				{
					if(scriptname[0] != '\0' && strcmp(namelist[i]->d_name, scriptname) == 0)
						{ script_found = true; }
					tpl_printf(vars, TPLAPPEND, "SCRIPTOPTIONS", "<option value=\"script.html?scriptname=%s\">%s</option>\n",
						urlencode(vars, namelist[i]->d_name), xml_encode(vars, namelist[i]->d_name));
				}
				free( namelist[i] );
			}
			free(namelist);
		}

		if(scriptname[0] != '\0')
		{
			char script_path[512];
			struct stat s;
			int32_t path_len = snprintf(script_path, sizeof(script_path), "%s/%s", cfg.http_script, scriptname);

			if(!script_found)
			{
				tpl_printf(vars, TPLADD, "SCRIPTRESULTOUT", "[Error]: Script \"%s\" not found!", xml_encode(vars, scriptname));
			}
			else if(path_len < 0 || (size_t)path_len >= sizeof(script_path))
			{
				tpl_addVar(vars, TPLADD, "SCRIPTRESULTOUT", "[Error]: Script path too long!");
			}
			else if(lstat(script_path, &s) != 0)
			{
				tpl_printf(vars, TPLADD, "SCRIPTRESULTOUT", "[Error]: Script \"%s\" not found!", xml_encode(vars, scriptname));
			}
			else if(!S_ISREG(s.st_mode) || access(script_path, X_OK) != 0)
			{
				tpl_printf(vars, TPLADD, "SCRIPTRESULTOUT", "[Error]: Script \"%s\" not executable!", xml_encode(vars, scriptname));

			}
			else
			{
#if !defined(__uClinux__)
				char *scriptparam = getParam(params, "scriptparam");
				char param_buf[512];
				char *argv[WEBIF_SCRIPT_MAX_ARGS + 2];
				argv[0] = script_path;
				argv[1] = NULL;
				if(scriptparam[0] != '\0')
				{
					if(cs_strlen(scriptparam) >= sizeof(param_buf))
					{
						tpl_addVar(vars, TPLADD, "SCRIPTRESULTOUT", "[Error]: Script parameters too long!");
						return tpl_getTpl(vars, "SCRIPT");

					}
					cs_strncpy(param_buf, scriptparam, sizeof(param_buf));
					if(webif_split_script_args(param_buf, &argv[1], WEBIF_SCRIPT_MAX_ARGS) < 0)
					{
						tpl_addVar(vars, TPLADD, "SCRIPTRESULTOUT", "[Error]: Invalid script parameters!");
						return tpl_getTpl(vars, "SCRIPT");
					}
				}

				cs_writeunlock(__func__, &http_lock);
				int32_t rc = webif_run_script(vars, script_path, argv);
				cs_writelock(__func__, &http_lock);
				tpl_printf(vars, TPLAPPEND, "CODE", "returncode: %d", rc);
				tpl_printf(vars, TPLADD, "SCRIPTNAME", "scriptname: %s", xml_encode(vars, scriptname));
#else
				tpl_addVar(vars, TPLADD, "SCRIPTRESULTOUT", "[Error]: Script execution not supported on this platform!");
#endif
			}
		}

	}
	return tpl_getTpl(vars, "SCRIPT");
}

static char *send_ncam_scanusb(struct templatevars * vars)
{
	setActiveMenu(vars, MNU_READERS);
#if !defined(__CYGWIN__)
	FILE *fp;
	char path[1035];

	fp = popen("lsusb -v | egrep '^Bus|^ *iSerial|^ *iProduct'", "r");
	if(!fgets(path, sizeof(path) - 1, fp) || !fp)
	{
		tpl_addVar(vars, TPLADD, "USBENTRY", "<b>lsusb:</b> Failed to run or not installed!");
		tpl_addVar(vars, TPLADD, "USBBIT", tpl_getTpl(vars, "SCANUSBBIT"));
	}
	else
	{
		do{
			tpl_addVar(vars, TPLADD, "USBENTRYCLASS", "");
			const char *enc_line = xml_encode(vars, line);
			if(strstr(line, elems[i + 3])) //match
			{
				tpl_addVar(vars, TPLADD, entry, enc_line);
				tpl_addVar(vars, TPLADD, "USBENTRYCLASS", "CLASS=\"scanusbsubhead\"");
			}
			else
			{
				tpl_printf(vars, TPLADD, entry, "&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;%s", enc_line);
			}
			tpl_addVar(vars, TPLAPPEND, "USBBIT", tpl_getTpl(vars, "SCANUSBBIT"));
		}
		while(fgets(line, sizeof(line) - 1, fp) != NULL);
		pclose(fp);
	}
#else
	tpl_addMsg(vars, "Function not supported in CYGWIN environment");
#endif
	return tpl_getTpl(vars, "SCANUSB");
}

#define WEBIF_LOG_VIEW_MAX_BYTES (512 * 1024)
#define WEBIF_FILE_STREAM_CHUNK  (32 * 1024)

static void webif_format_filesize(uint64_t bytes, char *buf, size_t buflen)
{
	if(bytes >= UINT64_C(1024) * UINT64_C(1024))
		{ snprintf(buf, buflen, "%.1f MB", (double)bytes / (1024.0 * 1024.0)); }
	else if(bytes >= UINT64_C(1024))
		{ snprintf(buf, buflen, "%" PRIu64 " KB", (uint64_t)((bytes + UINT64_C(1023)) / UINT64_C(1024))); }
	else
		{ snprintf(buf, buflen, "%" PRIu64 " B", bytes); }
}

static void webif_sanitize_buf_nuls(char *buf, size_t len)
{
	size_t i;
	for(i = 0; i < len; ++i)
	{
		if(buf[i] == '\0')
			{ buf[i] = ' '; }
	}
}

static void webif_add_download_logmenu(struct templatevars *vars, const char *file_param, const char *targetfile, const char *sep, uint8_t addmode)
{
	if(cs_strlen(targetfile) > 0 && !strstr(targetfile, "/dev/") && file_exists(targetfile) == 1)
	{
		tpl_addVar(vars, TPLADD, "DOWNLOADSEP", sep ? sep : "");
		tpl_addVar(vars, TPLADD, "DOWNLOADFILE", file_param);
		tpl_addVar(vars, addmode, "LOGMENU", tpl_getTpl(vars, "DOWNLOADLOG"));
	}
}

static char *webif_load_file_tail(FILE *fp, size_t max_bytes, uint64_t total_size)
{
	if(total_size > max_bytes)
	{
		if(fseeko(fp, (off_t)(total_size - max_bytes), SEEK_SET) != 0)
			{ return NULL; }
	}

	char *buf = NULL;
	if(!cs_malloc(&buf, max_bytes + 1))
		{ return NULL; }

	size_t used = 0;
	while(used < max_bytes)
	{
		size_t n = fread(buf + used, 1, max_bytes - used, fp);
		if(n == 0)
			{ break; }
		used += n;
	}
	webif_sanitize_buf_nuls(buf, used);
	buf[used] = '\0';

	if(total_size > max_bytes)
	{
		char *nl = strchr(buf, '\n');
		if(nl != NULL && nl[1] != '\0')
		{
			size_t remain = used - (size_t)((nl + 1) - buf);
			memmove(buf, nl + 1, remain + 1);
		}
	}
	return buf;
}

static char *webif_load_file_filtered_tail(FILE *fp, const char *filter, size_t max_bytes, bool *truncated, uint64_t *matched_bytes)
{
	char *ring = NULL;
	if(!cs_malloc(&ring, max_bytes))
		{ return NULL; }

	char line[4096];
	size_t write_pos = 0;
	uint64_t total_matched = 0;
	while(fgets(line, sizeof(line), fp) != NULL)
	{
		if(!strstr(line, filter))
			{ continue; }
		size_t linelen = strlen(line);
		total_matched += linelen;
		if(linelen >= max_bytes)
		{
			memcpy(ring, line + (linelen - max_bytes), max_bytes);
			write_pos = 0;
		}
		else if(write_pos + linelen <= max_bytes)
		{
			memcpy(ring + write_pos, line, linelen);
			write_pos = (write_pos + linelen) % max_bytes;
		}
		else
		{
			size_t first = max_bytes - write_pos;
			memcpy(ring + write_pos, line, first);
			memcpy(ring, line + first, linelen - first);
			write_pos = linelen - first;
		}
	}

	if(matched_bytes)
		{ *matched_bytes = total_matched; }

	size_t outlen = (total_matched <= max_bytes) ? (size_t)total_matched : max_bytes;
	char *out = NULL;
	if(!cs_malloc(&out, outlen + 1))
	{
		NULLFREE(ring);
		return NULL;
	}

	if(total_matched <= max_bytes)
	{
		memcpy(out, ring, outlen);
		out[outlen] = '\0';
	}
	else
	{
		size_t tail_part = max_bytes - write_pos;
		memcpy(out, ring + write_pos, tail_part);
		memcpy(out + tail_part, ring, write_pos);
		out[max_bytes] = '\0';
		char *nl = strchr(out, '\n');
		if(nl != NULL && nl[1] != '\0')
		{
			size_t remain = max_bytes - (size_t)((nl + 1) - out);
			memmove(out, nl + 1, remain + 1);
		}
		if(truncated)
			{ *truncated = true; }
	}
	NULLFREE(ring);
	return out;
}

static bool webif_resolve_download_log(const char *file_param, char *targetfile, size_t targetfile_len, char *dlname, size_t dlname_len)
{
	const char *fallback = NULL;
	targetfile[0] = '\0';
	dlname[0] = '\0';

	cs_writelock(__func__, &http_lock);
	if(streq(file_param, "logfile"))
	{
		snprintf(targetfile, targetfile_len, "%s", ESTR(cfg.logfile));
		fallback = "ncam.log";
	}
	else if(streq(file_param, "userfile"))
	{
		snprintf(targetfile, targetfile_len, "%s", ESTR(cfg.usrfile));
		fallback = "ncam-user.log";
	}
#ifdef CS_ANTICASC
	else if(streq(file_param, "anticasc"))
	{
		snprintf(targetfile, targetfile_len, "%s", ESTR(cfg.ac_logfile));
		fallback = "ncam-anticasc.log";
	}
#endif
	cs_writeunlock(__func__, &http_lock);

	if(!fallback || cs_strlen(targetfile) == 0 || strstr(targetfile, "/dev/"))
		{ return false; }

	const char *base = strrchr(targetfile, '/');
	const char *bslash = strrchr(targetfile, '\\');
	if(bslash && (!base || bslash > base))
		{ base = bslash; }
	base = base ? base + 1 : targetfile;

	size_t out = 0;
	for(; *base && out + 1 < dlname_len; ++base)
	{
		unsigned char c = (unsigned char)*base;
		if(isalnum(c) || c == '.' || c == '-' || c == '_')
			{ dlname[out++] = (char)c; }
	}
	dlname[out] = '\0';
	if(out == 0 || streq(dlname, ".") || streq(dlname, ".."))
		{ snprintf(dlname, dlname_len, "%s", fallback); }
	return true;
}

static void send_ncam_file_download(FILE *f, struct uriparams *params, char *extraheader, int8_t *keepalive)
{
	char targetfile[256];
	char dlname[128];
	const char *file_param = getParam(params, "file");

	if(!webif_resolve_download_log(file_param, targetfile, sizeof(targetfile), dlname, sizeof(dlname)))
	{
		send_error(f, 404, "Not Found", extraheader, "Log file does not exist or cannot be downloaded.", 0);
		return;
	}

	FILE *fp = fopen(targetfile, "rb");
	if(!fp)
	{
		send_error(f, 404, "Not Found", extraheader, "Log file does not exist or cannot be opened.", 0);
		return;
	}

	struct stat st;
	if(fstat(fileno(fp), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0)
	{
		fclose(fp);
		send_error(f, 404, "Not Found", extraheader, "Log file is not a regular file.", 0);
		return;
	}

	char *buf = NULL;
	if(!cs_malloc(&buf, WEBIF_FILE_STREAM_CHUNK))
	{
		fclose(fp);
		send_error500(f);
		return;
	}

	char combined_extra[512];
	if(extraheader && extraheader[0] != '\0')
	{
		snprintf(combined_extra, sizeof(combined_extra),
			"%s\r\nContent-Disposition: attachment; filename=\"%s\"",
			extraheader, dlname);
	}
	else
	{
		snprintf(combined_extra, sizeof(combined_extra),
			"Content-Disposition: attachment; filename=\"%s\"",
			dlname);
	}

	int64_t remaining = (int64_t)st.st_size;
	send_headers(f, 200, "OK", combined_extra, "text/plain; charset=utf-8", 0, remaining, NULL, 0);

	bool stream_ok = true;
	while(remaining > 0 && !exit_oscam)
	{
		size_t to_read = (remaining > WEBIF_FILE_STREAM_CHUNK) ? WEBIF_FILE_STREAM_CHUNK : (size_t)remaining;
		size_t n = fread(buf, 1, to_read, fp);
		if(n == 0)
		{
			stream_ok = false;
			break;
		}
		if(!webif_write_all(buf, f, n))
		{
			stream_ok = false;
			break;
		}
		remaining -= (int64_t)n;
	}
	if(remaining > 0)
		{ stream_ok = false; }

#ifdef WITH_SSL
	if(!ssl_active && fflush(f) != 0)
		{ stream_ok = false; }
#else
	if(fflush(f) != 0)
		{ stream_ok = false; }
#endif

	if(!stream_ok && keepalive)
		{ *keepalive = 0; }

	NULLFREE(buf);
	fclose(fp);
}

static void webif_truncate_regular_logfile(const char *targetfile)
{
	struct stat st;
	int fd;
	if(!targetfile || !targetfile[0])
		{ return; }
	if(streq(targetfile, "stdout") || streq(targetfile, "syslog") || streq(targetfile, "null") || strstr(targetfile, "/dev/"))
		{ return; }
	if(stat(targetfile, &st) != 0 || !S_ISREG(st.st_mode))
		{ return; }
	fd = open(targetfile, O_WRONLY);
	if(fd >= 0)
	{
		if(fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
		{
			if(ftruncate(fd, 0) != 0)
				{ cs_log_dbg(D_TRACE, "WebIf: failed to truncate log file %s", targetfile); }
		}
		close(fd);
	}
}


static void webif_process_logfile(struct templatevars * vars, struct uriparams * params, char *targetfile, size_t targetfile_len)
{
	snprintf(targetfile, targetfile_len, "%s", ESTR(cfg.logfile));
	if(strcmp(getParam(params, "clear"), "logfile") == 0 && !webif_deny_readonly(vars))
	{
		webif_truncate_regular_logfile(targetfile);
	}
#ifdef WITH_DEBUG
	// Debuglevel Selector
	int32_t i, lvl;
	for(i = 0; i < MAX_DEBUG_LEVELS; i++)
	{
		lvl = 1 << i;
		tpl_printf(vars, TPLADD, "TMPC", "DCLASS%d", lvl);
		tpl_printf(vars, TPLADD, "TMPV", "DEBUGVAL%d", lvl);
		if(cs_dblevel & lvl)
		{
			tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMPC"), "debugls");
			tpl_printf(vars, TPLADD, tpl_getVar(vars, "TMPV"), "%d", cs_dblevel - lvl);
		}
		else
		{
			tpl_addVar(vars, TPLADD, tpl_getVar(vars, "TMPC"), "debugl");
			tpl_printf(vars, TPLADD, tpl_getVar(vars, "TMPV"), "%d", cs_dblevel + lvl);
		}
	}
	if(cs_dblevel == D_ALL_DUMP)
		{ tpl_addVar(vars, TPLADD, "DCLASS65535", "debugls"); }
	else
		{ tpl_addVar(vars, TPLADD, "DCLASS65535", "debugl"); }
	tpl_addVar(vars, TPLADD, "CUSTOMPARAM", "&file=logfile");
	tpl_printf(vars, TPLADD, "ACTDEBUG", "%d", cs_dblevel);
	tpl_addVar(vars, TPLADD, "SDEBUG", tpl_getTpl(vars, "DEBUGSELECT"));
	tpl_addVar(vars, TPLADD, "NEXTPAGE", "files.html");
#endif
	if(!cfg.disablelog)
	{
		tpl_printf(vars, TPLADD, "SWITCH", "%d", 1);
		tpl_addVar(vars, TPLADD, "TEXT", "Stop Log");
		tpl_addVar(vars, TPLADD, "LOGMENU", tpl_getTpl(vars, "LOGMENUDISABLELOG"));

	}
	else
	{
		tpl_printf(vars, TPLADD, "SWITCH", "%d", 0);
		tpl_addVar(vars, TPLADD, "TEXT", "Start Log");
		tpl_addVar(vars, TPLADD, "LOGMENU", tpl_getTpl(vars, "LOGMENUDISABLELOG"));
	}
	tpl_addVar(vars, TPLAPPEND, "LOGMENU", tpl_getTpl(vars, "CLEARLOG"));
	webif_add_download_logmenu(vars, "logfile", targetfile, "<SPAN CLASS=\"debugt\">&nbsp;&nbsp;|&nbsp;&nbsp;</SPAN>", TPLAPPEND);
	return;
}

static void webif_process_userfile(struct templatevars * vars, struct uriparams * params, char *targetfile, size_t targetfile_len)
{
	snprintf(targetfile, targetfile_len, "%s", ESTR(cfg.usrfile));
	if(strcmp(getParam(params, "clear"), "usrfile") == 0 && !webif_deny_readonly(vars))
	{
		webif_truncate_regular_logfile(targetfile);
	}
	if(!cfg.disableuserfile)
	{
		tpl_printf(vars, TPLADD, "SWITCH", "%d", 1);
		tpl_addVar(vars, TPLADD, "TEXT", "Stop Log");
		tpl_addVar(vars, TPLADD, "LOGMENU", tpl_getTpl(vars, "LOGMENUONOFF"));
	}
	else
	{
		tpl_printf(vars, TPLADD, "SWITCH", "%d", 0);
		tpl_addVar(vars, TPLADD, "TEXT", "Start Log");
		tpl_addVar(vars, TPLADD, "LOGMENU", tpl_getTpl(vars, "LOGMENUONOFF"));
	}
	tpl_addVar(vars, TPLAPPEND, "LOGMENU", tpl_getTpl(vars, "CLEARUSERLOG"));
	webif_add_download_logmenu(vars, "userfile", targetfile, "&nbsp;&nbsp;|&nbsp;&nbsp;", TPLAPPEND);
	tpl_addVar(vars, TPLADD, "FFVAL", "all");
	tpl_addVar(vars, TPLADD, "FILTERFORMOPTIONS", tpl_getTpl(vars, "LOGMENUFILTERFORM"));
	struct s_auth *account;
	for(account = cfg.account; account; account = account->next)
	{
		tpl_addVar(vars, TPLADD, "FFVAL", xml_encode(vars, account->usr));
		tpl_addVar(vars, TPLADD, "FFSEL", strcmp(getParam(params, "filter"), account->usr) ? "" : "selected");
		tpl_addVar(vars, TPLAPPEND, "FILTERFORMOPTIONS", tpl_getTpl(vars, "LOGMENUFILTERFORM"));
	}
	tpl_addVar(vars, TPLADD, "FILTERFORM", tpl_getTpl(vars, "FILTERFORM"));
}

enum file_types { FTYPE_CONFIG, FTYPE_VERSION, FTYPE_ANTICASC, FTYPE_LOGFILE, FTYPE_USERFILE , FTYPE_GBOX };

struct files
{
	char *file;
	int menu_id;
	enum file_types type;
};

static char *send_ncam_files(struct templatevars * vars, struct uriparams * params, int8_t apicall)
{
	bool writable = false;
	const struct files *entry;
	static struct files config_files[] =
	{
	// id are used
	// new entry after last entry before first ifdef entry
	// ifdef must be add to end
		{ "ncam.version",   MNU_CFG_FVERSION,  FTYPE_VERSION },	// id 0
		{ "ncam.conf",      MNU_CFG_FCONF,     FTYPE_CONFIG },		// id 1
		{ "ncam.user",      MNU_CFG_FUSER,     FTYPE_CONFIG },		// id 2
		{ "ncam.server",    MNU_CFG_FSERVER,   FTYPE_CONFIG },		// id 3
		{ "ncam.srvid",     MNU_CFG_FSRVID,    FTYPE_CONFIG },		// id 4
		{ "ncam.srvid2",    MNU_CFG_FSRVID2,   FTYPE_CONFIG },		// id 5
		{ "logfile",         MNU_CFG_FLOGFILE,  FTYPE_LOGFILE },	// id 6
		{ "userfile",        MNU_CFG_FUSERFILE, FTYPE_USERFILE },	// id 7
		{ "css_file_name",   MNU_CFG_FCSS,      FTYPE_CONFIG },		// id 8
		{ "ncam.services",  MNU_CFG_FSERVICES, FTYPE_CONFIG },		// id 9
		{ "ncam.provid",    MNU_CFG_FPROVID,   FTYPE_CONFIG },		// id 10
		{ "ncam.tiers",     MNU_CFG_FTIERS,    FTYPE_CONFIG },		// id 11
		{ "ncam.ratelimit", MNU_CFG_FRATELIMIT,FTYPE_CONFIG },		// id 12
		{ "ncam.whitelist", MNU_CFG_FWHITELIST,FTYPE_CONFIG },		// id 13
#ifdef HAVE_DVBAPI
		{ "ncam.dvbapi",    MNU_CFG_FDVBAPI,   FTYPE_CONFIG },		// id 14
#endif
#ifdef CS_CACHEEX
		{ "ncam.fakecws",   MNU_CFG_FFAKECWS,  FTYPE_CONFIG },		// id 15
#endif
#ifdef CS_ANTICASC
		{ "anticasc",        MNU_CFG_FACLOG,    FTYPE_ANTICASC },	// id 16
#endif
#ifdef MODULE_SERIAL
		{ "ncam.twin",      MNU_CFG_FTWIN,     FTYPE_CONFIG },		// id 17
#endif
#ifdef MODULE_CONSTCW
		{ "constant.cw",     MNU_CFG_FKEYCW,    FTYPE_CONFIG },     // id 18
#endif
#ifdef MODULE_GBOX
		{ "sc.info",         MNU_GBX_FSCINF,    FTYPE_GBOX },     // id 19
		{ "share.info",      MNU_GBX_FSHRINF,   FTYPE_GBOX },     // id 20
		{ "share.onl",       MNU_GBX_FSHRONL,   FTYPE_GBOX },     // id 21
		{ "gbox.ver",        MNU_GBX_FVERS,     FTYPE_GBOX },     // id 22
		{ "attack.txt",      MNU_GBX_FATTACK,   FTYPE_GBOX },     // id 23
		{ "gsms.log",        MNU_GBX_FSMSLOG,   FTYPE_GBOX },     // id 24
		{ "gsms.ack",        MNU_GBX_FSMSACK,   FTYPE_GBOX },     // id 25
		{ "gsms.nack",       MNU_GBX_FSMSNACK,  FTYPE_GBOX },     // id 26
		{ "stats.info",      MNU_GBX_FSTAINF,   FTYPE_GBOX },     // id 27
		{ "expired.info",    MNU_GBX_FEXPINF,   FTYPE_GBOX },     // id 28
		{ "info.log",        MNU_GBX_INFOLOG,   FTYPE_GBOX },     // id 29
#endif
		{ "CCcam.cfg",       MNU_CFG_CCCAMCFG,  FTYPE_CONFIG },   // id 30
#ifdef WITH_EMU
		{ "SoftCam.Key",     MNU_CFG_FSOFTCAMKEY,FTYPE_CONFIG },  // id 31
#endif
		{ "ncam.fs" ,        MNU_CFG_FS,  FTYPE_CONFIG },         // id 32
		{ "task.cfg" ,       MNU_CFG_TASK,  FTYPE_CONFIG },       // id 33
		{ NULL, 0, 0 },
	};

	if(use_srvid2)
	{
		config_files[4].menu_id = MNU_CFG_FSRVID2;
		config_files[5].menu_id = MNU_CFG_FSRVID;
	}

	config_files[8].file = "";
	if(cfg.http_css)
	{
		if(strchr(cfg.http_css,'/'))
			config_files[8].file = strrchr(cfg.http_css, '/')+1;
		else if(strchr(cfg.http_css,'\\'))
			config_files[8].file = strrchr(cfg.http_css, '\\')+1;
		else
			config_files[8].file = cfg.http_css;
		tpl_addVar(vars, TPLADD, "FILE_USER_CSS", xml_encode(vars, config_files[8].file));
	}

	if(!apicall) { setActiveMenu(vars, MNU_FILES); }

	tpl_addVar(vars, TPLADD, "APIFILENAME", "null");
	tpl_addVar(vars, TPLADD, "APIWRITABLE", "0");

	if(use_srvid2)
	{
		tpl_printf(vars, TPLADD, "SRVID", "%s", "ncam.srvid2");
		tpl_printf(vars, TPLADD, "SRVIDSUB", "%s", "ncam.srvid");
	}
	else
	{
		tpl_printf(vars, TPLADD, "SRVID", "%s", "ncam.srvid");
		tpl_printf(vars, TPLADD, "SRVIDSUB", "%s", "ncam.srvid2");
	}

	char *stoplog = getParam(params, "stoplog");
	if(cs_strlen(stoplog) > 0 && !webif_deny_readonly(vars))
		{ cs_disable_log(atoi(stoplog)); }

	char *stopusrlog = getParam(params, "stopusrlog");
	if(cs_strlen(stopusrlog) > 0 && !webif_deny_readonly(vars))
		{ cfg.disableuserfile = atoi(stopusrlog); }

	char *debuglvl = getParam(params, "debug");
	if(cs_strlen(debuglvl) > 0 && !webif_deny_readonly(vars))
	{
#ifndef WITH_DEBUG
		cs_log("*** Warning: Debug Support not compiled in ***");
#else
		int32_t dblvl = atoi(debuglvl);
		if(dblvl >= 0 && dblvl <= 65535) { cs_dblevel = dblvl; }
		cs_log("%s debug_level=%d", "all", cs_dblevel);
#endif
	}
	// Process config files
	char *file = getParam(params, "file");
	char targetfile[256] = { 0 };
	int menu_id = 0;
	bool is_log_file = false;
	for(entry = config_files; entry->file; entry++)
	{
		if(streq(file, entry->file))
		{
			if(!apicall) { setActiveSubMenu(vars, entry->menu_id); }
			menu_id = entry->menu_id;
			switch(entry->type)
			{
			case FTYPE_CONFIG:
				writable = 1;
				get_config_filename(targetfile, sizeof(targetfile), entry->file);
				break;
			case FTYPE_VERSION:
				get_tmp_dir_filename(targetfile, sizeof(targetfile), entry->file);
				break;
			case FTYPE_ANTICASC:
#ifdef CS_ANTICASC
				is_log_file = true;
				if(!apicall)
				{
					snprintf(targetfile, sizeof(targetfile), "%s", ESTR(cfg.ac_logfile));
					webif_add_download_logmenu(vars, "anticasc", targetfile, "", TPLADD);
				}
#endif
				break;
			case FTYPE_LOGFILE:
				is_log_file = true;
				if(!apicall) { webif_process_logfile(vars, params, targetfile, sizeof(targetfile)); }
				break;
			case FTYPE_USERFILE:
				is_log_file = true;
				if(!apicall) { webif_process_userfile(vars, params, targetfile, sizeof(targetfile)); }
				break;
			case FTYPE_GBOX:
#ifdef MODULE_GBOX
				get_gbox_filename(targetfile, sizeof(targetfile), entry->file);
#endif
				break;
			}
			tpl_addVar(vars, TPLADD, "APIWRITABLE", (writable && !cfg.http_readonly) ? "1" : "0");
			tpl_addVar(vars, TPLADD, "APIFILENAME", entry->file);
			break;
		}
	}

	if(cfg.http_css)
	{
		tpl_addVar(vars, TPLADD, "VIEW_FILEMENUCSS", tpl_getTpl(vars, "FILEMENUCSS"));
	}

	if(!strstr(targetfile, "/dev/"))
	{
		if(strcmp(getParam(params, "action"), "Save") == 0 && !webif_deny_readonly(vars) && writable)
		{
			if((cs_strlen(targetfile) > 0) /*&& (file_exists(targetfile) == 1)*/)
			{
				FILE *fpsave;
				char *fcontent = getParam(params, "filecontent");
				if((fpsave = fopen(targetfile, "w")))
				{
					int32_t i, lastpos = 0, len = cs_strlen(fcontent) + 1;
					//write submitted file line by line to disk and remove windows linebreaks
					for(i = 0; i < len; ++i)
					{
						char tmp = fcontent[i];
						if(tmp == '\r' || tmp == '\n' || tmp == 0)
						{
							fcontent[i] = 0;
							fprintf(fpsave, "%s%s", fcontent + lastpos, tmp == 0 ? "" : "\n");
							if(tmp == '\r' && fcontent[i + 1] == '\n') { ++i; }
							lastpos = i + 1;
						}
					}
					fclose(fpsave);
					tpl_addVar(vars, TPLAPPEND, "APIFILENAME", " saved!");
					// Reinit on save
					switch(menu_id)
					{
					case MNU_CFG_FSRVID:
					case MNU_CFG_FSRVID2:
						init_srvid();
						break;
					case MNU_CFG_FPROVID:
						init_provid();
						break;
					case MNU_CFG_FUSER:
						cs_accounts_chk();
						break;
					case MNU_CFG_FDVBAPI:
						dvbapi_read_priority();
						break;
					case MNU_CFG_FWHITELIST:
						global_whitelist_read();
						break;
					case MNU_CFG_FFAKECWS:
						init_fakecws();
						break;
					default:
						break;
					}
				}
			}
		}

		if((cs_strlen(targetfile) > 0) && (file_exists(targetfile) == 1))
		{
			FILE *fp;
			if((fp = fopen(targetfile, "rb")) == NULL) { return "0"; }

			const char *filter = getParam(params, "filter");
			bool has_filter = (filter[0] != '\0' && strcmp(filter, "all") != 0);
			bool truncated = false;
			uint64_t total_size = 0;
			uint64_t matched_bytes = 0;
			size_t view_limit = (is_log_file && !apicall) ? WEBIF_LOG_VIEW_MAX_BYTES : 0;
			char *content = NULL;

			struct stat st;
			bool is_reg = (fstat(fileno(fp), &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0);
			if(is_reg)
				{ total_size = (uint64_t)st.st_size; }

			if(view_limit > 0 && has_filter)
			{
				content = webif_load_file_filtered_tail(fp, filter, view_limit, &truncated, &matched_bytes);
			}
			else if(view_limit > 0 && is_reg && total_size > view_limit)
			{
				content = webif_load_file_tail(fp, view_limit, total_size);
				truncated = true;
			}
			else
			{
				char buffer[4096];
				size_t total_read = 0;
				while(fgets(buffer, sizeof(buffer), fp) != NULL)
				{
					if(has_filter && !strstr(buffer, filter))
						{ continue; }
					if(view_limit > 0 && total_read >= view_limit)
					{
						truncated = true;
						break;
					}
					if(!apicall)
						{ tpl_addVar(vars, TPLAPPEND, "FILECONTENT", xml_encode(vars, buffer)); }
					else
						{ webif_append_cdata(vars, "FILECONTENT", buffer); }
					total_read += strlen(buffer);
				}
			}
			fclose(fp);

			if(content)
			{
				tpl_addVar(vars, TPLADD, "FILECONTENT", !apicall ? xml_encode(vars, content) : content);
				NULLFREE(content);
			}
			else if(view_limit > 0 && (has_filter || (is_reg && total_size > view_limit)))
			{
				tpl_addVar(vars, TPLADD, "FILECONTENT", "Error reading file (out of memory).");
				truncated = false;
			}

			if(truncated && !apicall)
			{
				char sizebuf[32], msg[192];
				if(has_filter)
				{
					webif_format_filesize(matched_bytes, sizebuf, sizeof(sizebuf));
					snprintf(msg, sizeof(msg), "Showing last %u KB of matching entries (%s matched). Use Download Log for the full file.",
						(unsigned)(WEBIF_LOG_VIEW_MAX_BYTES / 1024), sizebuf);
				}
				else
				{
					webif_format_filesize(total_size > 0 ? total_size : WEBIF_LOG_VIEW_MAX_BYTES, sizebuf, sizeof(sizebuf));
					snprintf(msg, sizeof(msg), "Showing last %u KB of %s. Use Download Log for the full file.",
						(unsigned)(WEBIF_LOG_VIEW_MAX_BYTES / 1024), sizebuf);
				}
				tpl_addMsg(vars, msg);
			}
		}
		else
		{
			tpl_addVar(vars, TPLAPPEND, "FILECONTENT", "File does not exist or no file selected!");
		}
	}
	else
	{
		tpl_addVar(vars, TPLAPPEND, "FILECONTENT", "File not valid!");
	}

	tpl_addVar(vars, TPLADD, "PART", xml_encode(vars, file));
	if(is_log_file && !apicall)
		{ tpl_addVar(vars, TPLADD, "ISLOGFILE", "1"); }

	if(!writable)
	{
		tpl_addVar(vars, TPLADD, "WRITEPROTECTION", tpl_getTpl(vars, "WRITEPROTECTION"));
		tpl_addVar(vars, TPLADD, "BTNDISABLED", "DISABLED");
	}

	if((cfg.cccam_cfg_enabled) && (!cfg.cccam_cfg_path))
		{ tpl_addVar(vars, TPLADD, "VIEW_FILEMENUCCCAMCFG", tpl_getTpl(vars, "FILEMENUCCCAMCFG")); }

	if(open_config_file("ncam.fs"))
		{ tpl_addVar(vars, TPLADD, "VIEW_FILEMENUFS", tpl_getTpl(vars, "FILEMENUFS")); }
	
	if(cfg.task_enabled)
		{ tpl_addVar(vars, TPLADD, "VIEW_FILEMENUTASK", tpl_getTpl(vars, "FILEMENUTASK")); }

	if(!apicall)
		{ return tpl_getTpl(vars, "FILE"); }
	else
		{ return tpl_getTpl(vars, "APIFILE"); }
}

static char *send_ncam_failban(struct templatevars * vars, struct uriparams * params, int8_t apicall)
{
	IN_ADDR_T ip2delete;
	set_null_ip(&ip2delete);
	LL_ITER itr = ll_iter_create(cfg.v_list);
	V_BAN *v_ban_entry;
	//int8_t apicall = 0; //remove before flight

	if(!apicall) { setActiveMenu(vars, MNU_FAILBAN); }

	if(strcmp(getParam(params, "action"), "delete") == 0 && !webif_deny_readonly(vars))
	{
		if(strcmp(getParam(params, "intip"), "all") == 0)
		{
			// clear whole list
			while((v_ban_entry = ll_iter_next(&itr)))
			{
				NULLFREE(v_ban_entry->info);
				ll_iter_remove_data(&itr);
			}
		}
		else
		{
			//we have a single IP
			cs_inet_addr(getParam(params, "intip"), &ip2delete);
			while((v_ban_entry = ll_iter_next(&itr)))
			{
				if(IP_EQUAL(v_ban_entry->v_ip, ip2delete))
				{
					NULLFREE(v_ban_entry->info);
					ll_iter_remove_data(&itr);
					break;
				}
			}
		}
	}
	ll_iter_reset(&itr);

	struct timeb now;
	cs_ftime(&now);

	while((v_ban_entry = ll_iter_next(&itr)))
	{
		int64_t gone = comp_timeb(&now, &v_ban_entry->v_time);
		time_t v_wall = time((time_t *)0) - (time_t)(gone / 1000);
		tpl_printf(vars, TPLADD, "IPADDRESS", "%s@%d", cs_inet_ntoa(v_ban_entry->v_ip), v_ban_entry->v_port);
		tpl_addVar(vars, TPLADD, "VIOLATIONUSER", xml_encode(vars, v_ban_entry->info ? v_ban_entry->info : "unknown"));
		struct tm st ;
		localtime_r(&v_wall, &st);
		if(!apicall)
		{
			tpl_printf(vars, TPLADD, "VIOLATIONDATE", "%04d-%02d-%02d %02d:%02d:%02d",
					st.tm_year + 1900, st.tm_mon + 1,
					st.tm_mday, st.tm_hour,
					st.tm_min, st.tm_sec);
		}
		else
		{
			char tbuffer [30];
			strftime(tbuffer, 30, "%Y-%m-%dT%H:%M:%S%z", &st);
			tpl_addVar(vars, TPLADD, "VIOLATIONDATE", tbuffer);
		}

		tpl_printf(vars, TPLADD, "VIOLATIONCOUNT", "%d", v_ban_entry->v_count);

		if(!apicall)
		{
			if(!v_ban_entry->acosc_entry)
			{ tpl_addVar(vars, TPLADD, "LEFTTIME", sec2timeformat(vars, (cfg.failbantime * 60) - (gone / 1000))); }
		else
				{ tpl_addVar(vars, TPLADD, "LEFTTIME", sec2timeformat(vars, v_ban_entry->acosc_penalty_dur - (gone / 1000))); }
		}
		else
		{
			if(!v_ban_entry->acosc_entry)
			{ tpl_printf(vars, TPLADD, "LEFTTIME", "%"PRId64"", (cfg.failbantime * 60) - (gone / 1000)); }
			else
				{ tpl_printf(vars, TPLADD, "LEFTTIME", "%"PRId64"", v_ban_entry->acosc_penalty_dur - (gone / 1000)); }
		}

		tpl_addVar(vars, TPLADD, "INTIP", cs_inet_ntoa(v_ban_entry->v_ip));

		if(!apicall)
			{ tpl_addVar(vars, TPLAPPEND, "FAILBANROW", tpl_getTpl(vars, "FAILBANBIT")); }
		else
			{ tpl_addVar(vars, TPLAPPEND, "APIFAILBANROW", tpl_getTpl(vars, "APIFAILBANBIT")); }
	}
	if(!apicall)
		{ return tpl_getTpl(vars, "FAILBAN"); }
	else
		{ return tpl_getTpl(vars, "APIFAILBAN"); }
}

static bool send_EMM(struct s_reader * rdr, uint16_t caid, const struct s_cardsystem *csystem, const uint8_t *emmhex, uint32_t len)
{
	if(NULL != rdr && NULL != rdr->client && NULL != emmhex && 0 != len)
	{
		EMM_PACKET *emm_pack = NULL;

		if(len <= sizeof(emm_pack->emm) && cs_malloc(&emm_pack, sizeof(EMM_PACKET)))
		{
			struct s_client *webif_client = cur_client();
			webif_client->grp = ~(group_t)0; /* to access to all readers */

			memset(emm_pack, '\0', sizeof(EMM_PACKET));
			emm_pack->client = webif_client;
			emm_pack->emmlen = len;
			memcpy(emm_pack->emm, emmhex, len);

			emm_pack->caid[0] = (caid >> 8) & 0xFF;
			emm_pack->caid[1] = caid & 0xFF;

			if(csystem && csystem->get_emm_type)
			{
				if(!csystem->get_emm_type(emm_pack, rdr))
				{
					rdr_log_dbg(rdr, D_EMM, "get_emm_type() returns error");
				}
			}

			cs_log_dbg(D_EMM, "emm is being sent to reader %s.", rdr->label);
			return add_job(rdr->client, ACTION_READER_EMM, emm_pack, sizeof(EMM_PACKET)) != 0;
		}
	}

	return false;
}

static bool process_single_emm(struct templatevars * vars, struct s_reader * rdr, uint16_t caid, const struct s_cardsystem *csystem, const char *ep)
{

	if(NULL != vars && NULL != rdr && NULL != ep)
	{
		char emmdata[1025] = {'\0'}; /*1024 + '\0'*/
		uint8_t emmhex[513] = {'\0'};
		char buff[7] = {'\0'};
		uint16_t len = 0;
		cs_strncpy(emmdata, ep, sizeof(emmdata));
		remove_white_chars(emmdata);

		if('\0' != emmdata[0])
		{
			len = cs_strlen(emmdata);
			tpl_addVar(vars, TPLADD, "EP", xml_encode(vars, strtoupper(emmdata)));
			if(key_atob_l(emmdata, emmhex, len))
			{
				tpl_addMsg(vars, "Single EMM has not been sent due to wrong value!");
			}
			else
			{
				len /= 2;
				snprintf(buff, sizeof(buff), "0x%02X", len);
				tpl_addVar(vars, TPLADD, "EP", xml_encode(vars, strtoupper(emmdata)));
				tpl_addVar(vars, TPLADD, "SIZE", buff);

				if(send_EMM(rdr, caid, csystem, emmhex, len))
				{
					tpl_addMsg(vars, "Single EMM has been sent.");
					return true;
				}
			}
		}
	}
	tpl_addVar(vars, TPLADD, "SIZE", "0x00");
	return false;
}
#define WEBIF_EMM_FILE_MAX_BYTES (1024 * 1024)

static bool webif_path_in_dir(const char *real_path, const char *dir)
{
	if(!real_path || !dir || !dir[0]) { return false; }
	char real_dir[PATH_MAX];
	if(!realpath(dir, real_dir)) { return false; }
	size_t dir_len = cs_strlen(real_dir);
	if(dir_len == 0) { return false; }
	if(dir_len == 1 && real_dir[0] == '/')
		{ return real_path[0] == '/'; }
	return strncmp(real_path, real_dir, dir_len) == 0 && real_path[dir_len] == '/';
}

static bool webif_resolve_emm_file(const char *input, char *out, size_t out_size)
{
	if(!input || !input[0] || !out || out_size == 0) { return false; }
	char candidate[PATH_MAX];
	const char *base = (cfg.emmlogdir && cfg.emmlogdir[0]) ? cfg.emmlogdir : cs_confdir;
	if(input[0] != '/' && base && base[0])
	{
		size_t blen = cs_strlen(base);
		int n = snprintf(candidate, sizeof(candidate), "%s%s%s", base, (blen > 0 && base[blen - 1] == '/') ? "" : "/", input);
		if(n < 0 || (size_t)n >= sizeof(candidate)) { return false; }
	}
	else
	{
		cs_strncpy(candidate, input, sizeof(candidate));
	}

	char resolved[PATH_MAX];
	if(!realpath(candidate, resolved)) { return false; }
	if(!webif_path_in_dir(resolved, cfg.emmlogdir) && !webif_path_in_dir(resolved, cs_confdir))
		{ return false; }

	struct stat st;
	if(stat(resolved, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > WEBIF_EMM_FILE_MAX_BYTES)
		{ return false; }

	if(cs_strlen(resolved) >= out_size) { return false; }
	cs_strncpy(out, resolved, out_size);
	return true;
}

static bool process_emm_file(struct templatevars * vars, struct s_reader * rdr, uint16_t caid, const struct s_cardsystem *csystem, const char *sFilePath)
{

	bool     bret     = false;
	uint32_t fsize    = 0;
	uint32_t rlines   = 0;
	uint32_t wemms    = 0;
	uint32_t errsize  = 0;
	char numerrl[256] = {'\0'};
	char buff[20]     = {'\0'};

	if(NULL != rdr && NULL != sFilePath && '\0' != sFilePath[0])
	{
		char sMessage[128] = {0};
		char resolved_path[PATH_MAX];
		if(webif_resolve_emm_file(sFilePath, resolved_path, sizeof(resolved_path)))
		{
			FILE *fp;
			if((fp = fopen(resolved_path, "r")))
			{
				char line[2048] = {'\0'};
				uint8_t emmhex[513] = {'\0'};
				uint32_t len = 0;

				tpl_addMsg(vars, "EMM file has been processed.");
				while(fgets(line, sizeof(line), fp))
				{
					++rlines;
					len = cs_strlen(remove_white_chars(line));

					// wrong emm
					if(len > (sizeof(emmhex) * 2) ||
							key_atob_l(line, emmhex, len))
					{
						if(errsize < sizeof(numerrl) - 1)
						{
							int32_t written = snprintf(numerrl + errsize, sizeof(numerrl) - errsize, "%d, ", rlines);
							if(written > 0)
							{
								if((size_t)written >= sizeof(numerrl) - errsize)
									{ errsize = sizeof(numerrl) - 1; }
								else
									{ errsize += (uint32_t)written; }
							}
						}
						continue;
					}
					len /= 2;
					if(send_EMM(rdr, caid, csystem, emmhex, len))
					{
						++wemms;
						struct s_client *cl = rdr->client;
						int32_t jcount = cl ? ll_count(cl->joblist) : 0;
						if (jcount > 200)
						{
							/* Give more time to process EMMs */
							cs_sleepms(1000);
						}
						rdr_log_dbg(rdr, D_READER, "pending emm jobs: %i, processed emms: %i", jcount, wemms);
					}
				}
				fsize = ftell(fp);
				fclose(fp);
			}
			else
			{
				snprintf(sMessage, sizeof(sMessage), "Cannot open file '%s' (errno=%d: %s)\n", xml_encode(vars, sFilePath), errno, strerror(errno));
				tpl_addMsg(vars, sMessage);
			}
		}
		else
		{
			tpl_addMsg(vars, "EMM file not found or not allowed (must be a regular file inside emmlogdir or config dir).");
		}
		bret = true;
	}

	snprintf(buff, sizeof(buff), "%d bytes", fsize);
	tpl_addVar(vars, TPLADD, "FSIZE", buff);
	snprintf(buff, sizeof(buff), "%d", rlines);
	tpl_addVar(vars, TPLADD, "NUMRLINE", buff);
	snprintf(buff, sizeof(buff), "%d", wemms);
	tpl_addVar(vars, TPLADD, "NUMWEMM", buff);
	tpl_addVar(vars, TPLADD, "ERRLINE", numerrl);

	return bret;
}

static char *send_ncam_EMM_running(struct templatevars * vars, struct uriparams * params)
{

	struct s_reader *rdr = NULL;

	setActiveMenu(vars, MNU_READERS);
	tpl_addVar(vars, TPLADD, "READER", xml_encode(vars, getParam(params, "label")));
	tpl_addVar(vars, TPLADD, "FNAME", xml_encode(vars, getParam(params, "emmfile")));

	if(webif_deny_readonly(vars))
		{ return tpl_getTpl(vars, "EMM_RUNNING"); }

	rdr = get_reader_by_label(getParam(params, "label"));
	if(rdr)
	{
		int32_t tcaid = dyn_word_atob(getParam(params, "emmcaid"));
		uint16_t caid = (-1 != tcaid) ? (uint16_t)tcaid : 0;
		char buff[7] = "";
		const struct s_cardsystem *csystem = NULL;
		int32_t proxy = is_cascading_reader(rdr);

		if((proxy || !rdr->csystem_active) && caid)    // network reader (R_CAMD35 R_NEWCAMD R_CS378X R_CCCAM)
		{
			if(proxy && !rdr->ph.c_send_emm)
			{
				tpl_addMsg(vars, "The reader does not support EMM's!");
				return tpl_getTpl(vars, "EMM_RUNNING");
			}

			csystem = get_cardsystem_by_caid(caid);
			if(!csystem)
			{
				rdr_log_dbg(rdr, D_EMM, "unable to find cardsystem for caid %04X", caid);
				caid = 0;
			}
		}
		else if(!proxy && rdr->csystem_active)     // local active reader
		{
			csystem = rdr->csystem;

			if(rdr->typ != R_EMU)
			{
				caid = rdr->caid;
			}
		}

		if(csystem)
		{
			tpl_addVar(vars, TPLADD, "SYSTEM", csystem->desc);
		}
		else
		{
			tpl_addVar(vars, TPLADD, "SYSTEM", "unknown");
		}
		if(caid)
		{
			snprintf(buff, sizeof(buff), "0x%04X", caid);
			tpl_addVar(vars, TPLADD, "CAID", buff);
		}
		else
		{
			tpl_addVar(vars, TPLADD, "CAID", "unknown");
		}

		process_single_emm(vars, rdr, caid, csystem, getParam(params, "ep"));
		process_emm_file(vars, rdr, caid, csystem, getParam(params, "emmfile"));
	}
	else
	{
		char sMessage[128] = {0};
		snprintf(sMessage, sizeof(sMessage), "READER \"%s\" not found!", xml_encode(vars, getParam(params, "label")));
		tpl_addMsg(vars, sMessage);
		tpl_addVar(vars, TPLADD, "READER", "reader not found");
	}

	return tpl_getTpl(vars, "EMM_RUNNING");
}

struct webif_emm_slot
{
	const char *tok;
	size_t len;
	uint32_t hash;
};

static bool webif_emm_hex_token(const char *line, const char **tok_start, size_t *tok_len)
{
	const char *p = line;
	int32_t field;
	for(field = 0; field < 4; field++)
	{
		while(*p == ' ' || *p == '\t') { p++; }
		if(!*p) { return false; }
		if(field == 3)
		{
			const char *start = p;
			while(*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') { p++; }
			*tok_start = start;
			*tok_len = (size_t)(p - start);
			return (*tok_len > 0);
		}
		while(*p && *p != ' ' && *p != '\t') { p++; }
	}
	return false;
}

static char *send_ncam_EMM(struct templatevars * vars, struct uriparams * params)
{

	setActiveMenu(vars, MNU_READERS);
	tpl_addVar(vars, TPLADD, "READER", xml_encode(vars, getParam(params, "label")));

	struct s_reader *rdr = NULL;
	rdr = get_reader_by_label(getParam(params, "label"));
	if(rdr && rdr->caid)
	{
		char buff[5] = "";
		snprintf(buff, sizeof(buff), "%04X", rdr->caid);
		tpl_addVar(vars, TPLADD, "CAID", buff);
		if(!is_cascading_reader(rdr))
		{
			tpl_addVar(vars, TPLADD, "READONLY", "readonly=\"readonly\"");
		}
	}

	FILE *fp;
	struct stat sb;
	char buffer[1024];
	char filename[128];
	char targetfile[256];
	char emm_txt[32];
	char emm_title[32];
	char *emm_path;
	char *emm_types[] = { "unique_emm", "shared_emm", "global_emm" };
	char *emm_names[] = { "RDREMMUNIQUE", "RDREMMSHARED", "RDREMMGLOBAL" };
	char *emm_cfg_names[] = { "httpemmuclean", "httpemmsclean", "httpemmgclean" };
	int32_t emm_max_size[] = { cfg.http_emmu_clean, cfg.http_emms_clean, cfg.http_emmg_clean };
	int num_emm_types = 3;
	int i;

	emm_path = (cfg.emmlogdir && cfg.emmlogdir[0]) ? cfg.emmlogdir : cs_confdir;
	size_t emm_path_len = cs_strlen(emm_path);
	bool safe_rdr_label = (rdr && rdr->label[0] && !strchr(rdr->label, '/') && !strchr(rdr->label, '\\') && !strstr(rdr->label, ".."));

	for( i = 0 ; safe_rdr_label && i < num_emm_types; i++ )
	{
		snprintf(filename, sizeof(filename), "%s_%s.log", rdr->label, emm_types[i]);
		snprintf(targetfile, sizeof(targetfile), "%s%s%s", emm_path, (emm_path_len > 0 && emm_path[emm_path_len - 1] == '/') ? "" : "/", filename);
		snprintf(emm_txt, sizeof(emm_txt), "%s_TXT", emm_names[i]);
		tpl_addVar(vars, TPLADD, emm_txt, xml_encode(vars, filename));

		if(stat(targetfile, &sb) == 0 && S_ISREG(sb.st_mode) && (fp = fopen(targetfile, "r")) != NULL)
		{
			tpl_printf(vars, TPLAPPEND, emm_txt, useLocal ? " (Size: %'.2f kB)" : " (Size: %.2f kB)", (double)sb.st_size/1024);

			if(emm_max_size[i]>=0)
			{
				snprintf(emm_title, sizeof(emm_title), "%s_TITLE", emm_names[i]);
				tpl_addVar(vars, TPLADD, emm_title, "title=\"Click Line to Copy EMM in Single EMM Write Field\"");
			}

			if(emm_max_size[i]>0)
			{
				uint32_t emms = 0, emmrs = 0, lines_cap = 0, idx;
				char **lines = NULL;
				char **kept = NULL;
				struct webif_emm_slot *htab = NULL;
				size_t hcap = 16, hmask;

				while(fgets(buffer, sizeof(buffer), fp) != NULL)
				{
					size_t llen = cs_strlen(buffer);
					while(llen > 0 && (buffer[llen - 1] == '\n' || buffer[llen - 1] == '\r'))
						{ buffer[--llen] = '\0'; }
					if(emms >= lines_cap)
					{
						uint32_t new_cap = lines_cap ? lines_cap * 2 : 64;
						if(new_cap < lines_cap || !cs_realloc(&lines, (size_t)new_cap * sizeof(*lines)))
							{ break; }
						lines_cap = new_cap;
					}
					lines[emms] = cs_strdup(buffer);
					if(!lines[emms]) { break; }
					emms++;
				}

				if(emms > 0)
				{
					while(hcap < (size_t)emms * 2) { hcap <<= 1; }
					hmask = hcap - 1;
					if(cs_malloc(&kept, (size_t)emms * sizeof(*kept)) && cs_malloc(&htab, hcap * sizeof(*htab)))
					{
						for(idx = emms; idx > 0; --idx)
						{
							const char *tok = NULL;
							size_t tok_len = 0;
							if(!webif_emm_hex_token(lines[idx - 1], &tok, &tok_len))
								{ continue; }
							uint32_t h = jhash(tok, tok_len);
							size_t slot = (size_t)h & hmask;
							bool seen = false;
							while(htab[slot].tok != NULL)
							{
								if(htab[slot].hash == h && htab[slot].len == tok_len && memcmp(htab[slot].tok, tok, tok_len) == 0)
								{
									seen = true;
									break;
								}
								slot = (slot + 1) & hmask;
							}
							if(!seen)
							{
								htab[slot].tok = tok;
								htab[slot].len = tok_len;
								htab[slot].hash = h;
								kept[emmrs++] = lines[idx - 1];
							}
						}
					}
				}

				tpl_printf(vars, TPLAPPEND, emm_txt, useLocal ? ": %'u different EMM's from a total of %'u Entries" : ": %u different EMM's from a total of %u Entries", emmrs, emms);
				for(idx = emmrs; idx > 0; --idx)
				{
					tpl_printf(vars, TPLAPPEND, emm_names[i], "<a class=\"tosingleemm\" href=\"#\">%s</a>\n", xml_encode(vars, kept[idx - 1]));
				}

				if(emmrs > 0 && sb.st_size > emm_max_size[i]*1024 && !cfg.http_readonly)
				{
					char orgfile[268];
					int f=0;
					do {
						snprintf(orgfile, sizeof(orgfile), "%s.%d", targetfile, f);
						f++;
					} while(access(orgfile, F_OK) != -1);

					if(rename(targetfile, orgfile) == 0)
					{
						FILE *fs = fopen(targetfile, "w");
						if (fs)
						{
							for(idx = emmrs; idx > 0; --idx)
							{
								fprintf(fs, "%s\n", kept[idx - 1]);
							}
							fclose(fs);
						}
						tpl_printf(vars, TPLAPPEND, emm_txt, "<br><b>New reduced File created!</b> Size of Original File is higher as %d kB, saved to %s", emm_max_size[i], xml_encode(vars, orgfile));
					}
				}
				
				NULLFREE(htab);
				NULLFREE(kept);
				for(idx = 0; idx < emms; idx++)
					{ NULLFREE(lines[idx]); }
				NULLFREE(lines);
			}
			else if (emm_max_size[i]==0)
			{
				while(fgets(buffer, sizeof(buffer), fp) != NULL)
				{
					tpl_printf(vars, TPLAPPEND, emm_names[i], "<a class=\"tosingleemm\" href=\"#\">%s</a>", xml_encode(vars, buffer));
				}
			}
			else
			{
				tpl_printf(vars, TPLADD, emm_names[i],"Viewing of EMM File deactivated.<br>Set %s in Config Webif to 0 or higher for viewing or filtering EMM File.", emm_cfg_names[i]);
			}
			fclose(fp);
		}
		if(strcmp(tpl_getVar(vars, emm_names[i]),"")==0) { tpl_addVar(vars, TPLADD, emm_names[i],"no saved EMM's"); }
	}

	return tpl_getTpl(vars, "ASKEMM");
}

#ifdef CS_CACHEEX
static uint64_t get_cacheex_node(struct s_client * cl)
{
	uint64_t node = 0x00;
#if defined(MODULE_CCCAM) || defined(MODULE_CAMD35) || defined(MODULE_CAMD35_TCP)
	struct s_module *module = (cl->reader ? &cl->reader->ph : get_module(cl));
#else
	cs_log_dbg(D_CACHEEX, "%s cacheex_node: null", cl->reader->device);
#endif
#ifdef MODULE_CCCAM
	if(module->num == R_CCCAM && cl->cc)
	{
		struct cc_data *cc = cl->cc;
		memcpy(&node, cc->peer_node_id, 8);
	}
#ifdef MODULE_CAMD35
	else
#endif
#endif
#ifdef MODULE_CAMD35
		if(module->num == R_CAMD35)
		{
			memcpy(&node, cl->ncd_skey, 8);
		}
#ifdef MODULE_CAMD35_TCP
		else
#endif
#endif
#ifdef MODULE_CAMD35_TCP
			if(module->num == R_CS378X)
			{
				memcpy(&node, cl->ncd_skey, 8);
			}
#endif
	return node;
}


static char *send_ncam_cacheex(struct templatevars * vars, struct uriparams * params, int8_t apicall)
{

	if(!apicall) { setActiveMenu(vars, MNU_CACHEEX); }

	if(strcmp(getParam(params, "x"), "x") == 0)
	{
		// avoid compilerwarning unused vars
	}
	char *level[] = {"NONE", "CACHE PULL", "CACHE PUSH", "REVERSE CACHE PUSH"};
	char *getting = "<IMG SRC=\"image?i=ICARRL\" ALT=\"Getting\">";
	char *pushing = "<IMG SRC=\"image?i=ICARRR\" ALT=\"Pushing\">";
	const char *dir_getting = (apicall == 2) ? "getting" : getting;
	const char *dir_pushing = (apicall == 2) ? "pushing" : pushing;
	char *rowvariable = "";

	int16_t written = 0;
#ifdef CS_CACHEEX_AIO
	int16_t i = 0;
#endif
	struct s_client *cl;
	time_t now = time((time_t *)0);
	int delimiter=0;

	if(!apicall)
	{
		if(strcmp(getParam(params, "action"), "resetallcacheexstats") == 0 && !webif_deny_readonly(vars))
		{
			cacheex_clear_all_stats();
		}
	}

#ifdef CS_CACHEEX_AIO
	tpl_printf(vars, TPLADD, "CACHEEXSTATSCOLS", "15");
	tpl_printf(vars, TPLADD, "CACHEEXPUSHLGDATA", "<TH data-sort=""\"int""\" class=""\"sortable""\">Push(lg)</TH>");
	tpl_printf(vars, TPLADD, "CACHEEXGOTLGDATA", "<TH data-sort=""\"int""\" class=""\"sortable""\">Got(lg)</TH>");
	tpl_printf(vars, TPLADD, "CACHEEXHITDATA", "<TH data-sort=""\"float""\" class=""\"sortable""\">Hit %%</TH>");
#else
	tpl_printf(vars, TPLADD, "CACHEEXSTATSCOLS", "12");
#endif

	tpl_printf(vars, TPLADD, "OWN_CACHEEX_NODEID", "%" PRIu64 "X", cacheex_node_id(cacheex_peer_id));

	const char *cacheex_name_link_tpl = NULL;
	tpl_addVar(vars, TPLADD, "CLIENTDESCRIPTION", "");

	cs_readlock(__func__, &clientlist_lock);
	for(cl = first_client; cl ; cl = cl->next)
	{
#ifdef CS_CACHEEX_AIO
		i++;
		char classname[20];
		snprintf(classname, sizeof(classname), "class%02d", i);
		tpl_addVar(vars, TPLADD, "CLASSNAME", classname);
#endif
		if(cl->typ == 'c' && cl->account && cl->account->cacheex.mode)
		{
			cacheex_name_link_tpl = "SUSER";
			tpl_addVar(vars, TPLADD, "TYPE", "Client");
			if(!apicall)
			{
				tpl_addVar(vars, TPLADD, "USERNAME", xml_encode(vars, cl->account->usr));
				tpl_addVar(vars, TPLADD, "USERENC", urlencode(vars, cl->account->usr));

				if(cl->account->description)
				{
					tpl_printf(vars, TPLADD, "CLIENTDESCRIPTION","%s(%s)",!apicall?"&#13;":"",xml_encode(vars, cl->account->description));
				}
				else
				{
					tpl_addVar(vars, TPLADD, "CLIENTDESCRIPTION", "");
				}
			}
			else
			{
				tpl_addVar(vars, TPLADD, "NAME", webif_encode_value(vars, cl->account->usr, apicall));

				if(cl->account->description)
				{
					tpl_addVar(vars, TPLADD, "CLIENTDESCRIPTION", webif_encode_value(vars, cl->account->description, apicall));
				}
				else
				{
					tpl_addVar(vars, TPLADD, "CLIENTDESCRIPTION", "");
				}
			}

			if(IP_ISSET(cl->ip))
				{ tpl_addVar(vars, TPLADD, "IP", cs_inet_ntoa(cl->ip)); }
			else if(cl->login > cl->logout)
				{ tpl_addVar(vars, TPLADD, "IP", "camd.socket"); }
			else
				{ tpl_addVar(vars, TPLADD, "IP", ""); }
			tpl_printf(vars, TPLADD, "NODE", "%" PRIu64 "X", get_cacheex_node(cl));
			tpl_addVar(vars, TPLADD, "LEVEL", level[cl->account->cacheex.mode]);
			tpl_printf(vars, TPLADD, "PUSH", "%d", cl->account->cwcacheexpush);
			tpl_printf(vars, TPLADD, "GOT", "%d", cl->account->cwcacheexgot);
			tpl_printf(vars, TPLADD, "CWCINFO", "%d", cl->account->cwc_info);
			tpl_printf(vars, TPLADD, "HIT", "%d", cl->account->cwcacheexhit);
			tpl_printf(vars, TPLADD, "ERR", "%d", cl->account->cwcacheexerr);
			tpl_printf(vars, TPLADD, "ERRCW", "%d", cl->account->cwcacheexerrcw);
#ifdef CS_CACHEEX_AIO
			tpl_printf(vars, TPLADD, "GOTLG", "%d", cl->account->cwcacheexgotlg);
			tpl_printf(vars, TPLADD, "PUSHLG", "%d", cl->account->cwcacheexpushlg);
			tpl_printf(vars, TPLADD, "REL_CACHEXHITGOT", "%.2f", (double)(cl->account->cwcacheexhit ? (double)cl->account->cwcacheexhit : 0) * 100 / (double)(cl->account->cwcacheexgot ? cl->account->cwcacheexgot : 1));
#endif
			tpl_addVar(vars, TPLADD, "DIRECTIONIMG", (cl->account->cacheex.mode == 3) ? dir_getting : dir_pushing);
			tpl_addVar(vars, TPLADD, "ROWTYPE", "client");
			rowvariable = "TABLECLIENTROWS";
			written = 1;
		}
		else if((cl->typ == 'p' || cl->typ == 'r') && (cl->reader && cl->reader->cacheex.mode))
		{
			cacheex_name_link_tpl = "SREADER";
			tpl_addVar(vars, TPLADD, "TYPE", "Reader");

			if(!apicall)
			{
				tpl_addVar(vars, TPLADD, "READERNAME", xml_encode(vars, cl->reader->label));
				tpl_addVar(vars, TPLADD, "READERNAMEENC", urlencode(vars, cl->reader->label));

				if(cl->reader->description)
				{
					tpl_printf(vars, TPLADD, "CLIENTDESCRIPTION","%s(%s)",!apicall?"&#13;":"",xml_encode(vars, cl->reader->description));
				}
				else
				{
					tpl_addVar(vars, TPLADD, "CLIENTDESCRIPTION", "");
				}
			}
			else
			{
				tpl_addVar(vars, TPLADD, "NAME", webif_encode_value(vars, cl->reader->label, apicall));

				if(cl->reader->description)
				{
					tpl_addVar(vars, TPLADD, "CLIENTDESCRIPTION", webif_encode_value(vars, cl->reader->description, apicall));
				}
				else
				{
					tpl_addVar(vars, TPLADD, "CLIENTDESCRIPTION", "");
				}
			}

			if(IP_ISSET(cl->ip))
				{ tpl_addVar(vars, TPLADD, "IP", cs_inet_ntoa(cl->ip)); }
			else if(cl->reader && cl->reader->tcp_connected)
				{ tpl_addVar(vars, TPLADD, "IP", "camd.socket"); }
			else
				{ tpl_addVar(vars, TPLADD, "IP", ""); }
			tpl_printf(vars, TPLADD, "NODE", "%" PRIu64 "X", get_cacheex_node(cl));
			tpl_addVar(vars, TPLADD, "LEVEL", level[cl->reader->cacheex.mode]);
			tpl_printf(vars, TPLADD, "PUSH", "%d", cl->cwcacheexpush);
			tpl_printf(vars, TPLADD, "CWCINFO", "%d", cl->cwc_info);
			tpl_printf(vars, TPLADD, "GOT", "%d", cl->cwcacheexgot);
			tpl_printf(vars, TPLADD, "CWCINFO", "%d", cl->cwc_info);
			tpl_printf(vars, TPLADD, "HIT", "%d", cl->cwcacheexhit);
			tpl_printf(vars, TPLADD, "ERR", "%d", cl->cwcacheexerr);
			tpl_printf(vars, TPLADD, "ERRCW", "%d", cl->cwcacheexerrcw);
#ifdef CS_CACHEEX_AIO
			tpl_printf(vars, TPLADD, "GOTLG", "%d", cl->cwcacheexgotlg);
			tpl_printf(vars, TPLADD, "PUSHLG", "%d", cl->cwcacheexpushlg);
			tpl_printf(vars, TPLADD, "REL_CACHEXHITGOT", "%.2f", (double)(cl->cwcacheexhit ? (double)cl->cwcacheexhit : 0) * 100 / (double)(cl->cwcacheexgot ? cl->cwcacheexgot : 1));
#endif
			tpl_addVar(vars, TPLADD, "DIRECTIONIMG", (cl->reader->cacheex.mode == 3) ? dir_pushing : dir_getting);
			tpl_addVar(vars, TPLADD, "ROWTYPE", "reader");

			rowvariable = "TABLEREADERROWS";
			written = 1;
		}
		else if(get_module(cl)->listenertype == LIS_CSPUDP)
		{
			cacheex_name_link_tpl = "SREADER";
			tpl_addVar(vars, TPLADD, "TYPE", "csp");

			if(!apicall)
			{
				tpl_addVar(vars, TPLADD, "READERNAME", "csp");
				tpl_addVar(vars, TPLADD, "READERNAMEENC", "csp");
			}
			else
			{
				tpl_addVar(vars, TPLADD, "NAME", "csp");
			}

			if(IP_ISSET(cl->ip))
				{ tpl_addVar(vars, TPLADD, "IP", cs_inet_ntoa(cl->ip)); }
			else if(cl->login > cl->logout)
				{ tpl_addVar(vars, TPLADD, "IP", "camd.socket"); }
			else
				{ tpl_addVar(vars, TPLADD, "IP", ""); }
			tpl_addVar(vars, TPLADD, "NODE", "csp");

			if(cl->cwcacheexping)
			{
				tpl_printf(vars, TPLADD, "LEVEL", "csp (%d ms)", cl->cwcacheexping);
			}
			else
			{
				tpl_addVar(vars, TPLADD, "LEVEL", "csp");
			}

			tpl_printf(vars, TPLADD, "PUSH", "%d", cl->cwcacheexpush);
			tpl_printf(vars, TPLADD, "GOT", "%d", cl->cwcacheexgot);
			tpl_printf(vars, TPLADD, "HIT", "%d", cl->cwcacheexhit);
			tpl_printf(vars, TPLADD, "ERR", "%d", cl->cwcacheexerr);
			tpl_printf(vars, TPLADD, "ERRCW", "%d", cl->cwcacheexerrcw);
#ifdef CS_CACHEEX_AIO
			tpl_printf(vars, TPLADD, "GOTLG", "%d", cl->cwcacheexgotlg);
			tpl_printf(vars, TPLADD, "PUSHLG", "%d", cl->cwcacheexpushlg);
			tpl_printf(vars, TPLADD, "REL_CACHEXHITGOT", "%.2f", (double)(cl->cwcacheexhit ? (double)cl->cwcacheexhit : 0) * 100 / (double)(cl->cwcacheexgot ? cl->cwcacheexgot : 1));
#endif
			tpl_addVar(vars, TPLADD, "DIRECTIONIMG", dir_getting);
			tpl_addVar(vars, TPLADD, "ROWTYPE", "csp");
			rowvariable = "TABLECLIENTROWS";
			written = 1;
		}

		if(written)
		{
			if(!apicall)
			{
				tpl_addVar(vars, TPLADD, "NAME", tpl_getTpl(vars, cacheex_name_link_tpl));
			}
#ifdef CS_CACHEEX_AIO
			tpl_addVar(vars, TPLAPPEND, rowvariable, tpl_getTpl(vars, "CACHEEXAIOTABLEROW"));
#else
			tpl_addVar(vars, TPLAPPEND, rowvariable, tpl_getTpl(vars, "CACHEEXTABLEROW"));
#endif

			if(cl->ll_cacheex_stats)
			{
				LL_ITER itr = ll_iter_create(cl->ll_cacheex_stats);
				S_CACHEEX_STAT_ENTRY *cacheex_stats_entry;

				while((cacheex_stats_entry = ll_iter_next(&itr)))
				{
					tpl_addVar(vars, TPLADD, "DIRECTIONIMG", "");
					if(now - cacheex_stats_entry->cache_last < 20)
						{ tpl_addVar(vars, TPLADD, "TYPE", cacheex_stats_entry->cache_direction == 0 ? dir_pushing : dir_getting); }
					else
						{ tpl_addVar(vars, TPLADD, "TYPE", ""); }
					tpl_printf(vars, TPLADD, "NAME", "%04X@%06X:%04X", cacheex_stats_entry->cache_caid,
							   cacheex_stats_entry->cache_prid,
							   cacheex_stats_entry->cache_srvid);
					if(cacheex_stats_entry->cache_direction == 0)
					{
						tpl_printf(vars, TPLADD, "PUSH", "%d", cacheex_stats_entry->cache_count);
#ifdef CS_CACHEEX_AIO
						tpl_printf(vars, TPLADD, "PUSHLG", "%d", cacheex_stats_entry->cache_count_lg);
						tpl_addVar(vars, TPLADD, "GOTLG", "");
#endif
						tpl_addVar(vars, TPLADD, "GOT", "");
					}
					else
					{
						tpl_printf(vars, TPLADD, "GOT", "%d", cacheex_stats_entry->cache_count);
#ifdef CS_CACHEEX_AIO
						tpl_printf(vars, TPLADD, "GOTLG", "%d", cacheex_stats_entry->cache_count_lg);
						tpl_addVar(vars, TPLADD, "PUSHLG", "");
#endif
						tpl_addVar(vars, TPLADD, "PUSH", "");
					}
					tpl_addVar(vars, TPLADD, "HIT", "");
#ifdef CS_CACHEEX_AIO
					tpl_addVar(vars, TPLADD, "REL_CACHEXHITGOT", "");
#endif
					char channame[CS_SERVICENAME_SIZE];
					const char *lastchan = webif_encode_value(vars, get_servicename(cl, cacheex_stats_entry->cache_srvid, cacheex_stats_entry->cache_prid, cacheex_stats_entry->cache_caid, channame, sizeof(channame)), apicall);
					tpl_addVar(vars, TPLADD, "LEVEL", lastchan);
					if (apicall == 2)
					{
						tpl_printf(vars, TPLADD, "ROWID", "%d", delimiter);
						tpl_printf(vars, TPLADD, "JSONDELIMITER", "%s", (delimiter > 0)?",":"");
						tpl_addVar(vars, TPLAPPEND, "JSONCACHEEXBITS", tpl_getTpl(vars, "JSONCACHEEXBIT"));
						delimiter++;
					}
					else
					{
#ifdef CS_CACHEEX_AIO
						tpl_addVar(vars, TPLAPPEND, rowvariable, tpl_getTpl(vars, "CACHEEXAIOTABLEROWSTATS"));
#else
						tpl_addVar(vars, TPLAPPEND, rowvariable, tpl_getTpl(vars, "CACHEEXTABLEROW"));
#endif
					}
				}
			}
			written = 0;
		}
	}
	cs_readunlock(__func__, &clientlist_lock);

	float cachesum = first_client ? first_client->cwcacheexgot : 1;
	if(cachesum < 1)
	{
		cachesum = 1;
	}
	tpl_printf(vars, TPLADD, "TOTAL_CACHEXPUSH", PRINTF_LOCAL_D, first_client ? first_client->cwcacheexpush : 0);
	tpl_addVar(vars, TPLADD, "TOTAL_CACHEXPUSH_IMG", pushing);
	tpl_printf(vars, TPLADD, "TOTAL_CACHEXGOT", PRINTF_LOCAL_D, first_client ? first_client->cwcacheexgot : 0);
	tpl_addVar(vars, TPLADD, "TOTAL_CACHEXGOT_IMG", getting);
	tpl_printf(vars, TPLADD, "TOTAL_CACHEXHIT", PRINTF_LOCAL_D, first_client ? first_client->cwcacheexhit : 0);
	tpl_printf(vars, TPLADD, "TOTAL_CACHESIZE", "%d", cache_size());
#ifdef CS_CACHEEX_AIO
	tpl_printf(vars, TPLADD, "TOTAL_CACHESIZE_LG", "%u", cache_size_lg());
#endif
	tpl_printf(vars, TPLADD, "REL_CACHEXHIT", "%.2f", (first_client ? first_client->cwcacheexhit : 0) * 100 / cachesum);

	if(!apicall)
		{ return tpl_getTpl(vars, "CACHEEXPAGE"); }
	else
	{
		return tpl_getTpl(vars, "JSONCACHEEX");
	}
}
#endif

static char *send_ncam_api(struct templatevars * vars, FILE * f, struct uriparams * params, int8_t *keepalive, int8_t apicall, char *extraheader)
{
	if(strcmp(getParam(params, "part"), "status") == 0)
	{
		return send_ncam_status(vars, params, apicall);
	}
	else if(strcmp(getParam(params, "part"), "userstats") == 0)
	{
		return send_ncam_user_config(vars, params, apicall);
	}
	else if(strcmp(getParam(params, "part"), "failban") == 0)
	{
		return send_ncam_failban(vars, params, apicall);
	}
#ifdef CS_CACHEEX
	else if(strcmp(getParam(params, "part"), "cacheex") == 0)
	{
		return send_ncam_cacheex(vars, params, apicall);
	}
#endif
	else if(strcmp(getParam(params, "part"), "files") == 0)
	{
		return send_ncam_files(vars, params, apicall);
	}
	else if(strcmp(getParam(params, "part"), "readerlist") == 0)
	{
		return send_ncam_reader(vars, params, apicall);
	}
	else if(strcmp(getParam(params, "part"), "serverconfig") == 0)
	{
		//Send Errormessage
		tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "serverconfig not yet avail");
		return tpl_getTpl(vars, "APIERROR");
	}
	else if(strcmp(getParam(params, "part"), "userconfig") == 0)
	{
		if(((strcmp(getParam(params, "action"), "Save") == 0) ||
				(strcmp(getParam(params, "action"), "Save As") == 0)) && cfg.http_readonly == 1)
		{
			//Send Errormessage
			tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "API is in readonly mode");
			return tpl_getTpl(vars, "APIERROR");
		}
		else
		{
			struct s_auth *account = get_account_by_name(getParam(params, "user"));
			if(!account && strcmp(getParam(params, "action"), "Save"))
			{
				//Send Errormessage
				tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "user not exist");
				return tpl_getTpl(vars, "APIERROR");
			}
			else
			{
				return send_ncam_user_config_edit(vars, params, apicall);
			}
		}
	}
	else if(strcmp(getParam(params, "part"), "entitlement") == 0)
	{

		if(strcmp(getParam(params, "label"), ""))
		{
			struct s_reader *rdr = get_reader_by_label(getParam(params, "label"));
			if(rdr)
			{
				if(rdr->enable == 1)
				{
					return send_ncam_entitlement(vars, params, apicall);
				}
				else
				{
					//Send Errormessage
					tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "no cccam reader or disabled");
					return tpl_getTpl(vars, "APIERROR");
				}
			}
			else
			{
				//Send Errormessage
				tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "reader not exist");
				return tpl_getTpl(vars, "APIERROR");
			}
		}
		else
		{
			//Send Errormessage
			tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "no reader selected");
			return tpl_getTpl(vars, "APIERROR");
		}
	}
	else if(strcmp(getParam(params, "part"), "ecmhistory") == 0)
	{
		int32_t isec;
		int32_t shown;
		time_t now = time((time_t *)0);
		const char *usr;
		struct s_client *cl;
		cs_readlock(__func__, &clientlist_lock);
		for(cl = first_client; cl ; cl = cl->next)
		{
			if(cl->wihidden != 1)
			{
				isec = now - cl->lastecm;
				usr = username(cl);
				shown = 0;
				if(strcmp(getParam(params, "label"), "") == 0)
				{
					if(strcmp(getParam(params, "type"), "servers") == 0)
					{
						if(cl->typ == 'p' || cl->typ == 'r')
							{ shown = 1; }
					}
					else if(strcmp(getParam(params, "type"), "users") == 0)
					{
						if(cl->typ == 'c')
							{ shown = 1; }
					}
					else
					{
						shown = 1;
					}
				}
				else if(strcmp(getParam(params, "label"), usr) == 0)
				{
					shown = 1;
				}
				if(shown == 1)
				{
					tpl_printf(vars, TPLADD, "CLIENTTYPE", "%c", cl->typ);
					tpl_addVar(vars, TPLADD, "CLIENTUSER", xml_encode(vars, usr));
					if(cl->typ == 'c' || cl->typ == 'm')
					{
						tpl_addVar(vars, TPLADD, "CLIENTDESCRIPTION", xml_encode(vars, (cl->account && cl->account->description) ? cl->account->description : ""));
					}
					else if(cl->typ == 'p' || cl->typ == 'r')
					{
						tpl_addVar(vars, TPLADD, "CLIENTDESCRIPTION", xml_encode(vars, (cl->reader && cl->reader->description) ? cl->reader->description : ""));
					}
					else
					{
						tpl_addVar(vars, TPLADD, "CLIENTDESCRIPTION", "");
					}
					tpl_printf(vars, TPLADD, "CLIENTLASTRESPONSETIME", "%d", cl->cwlastresptime ? cl->cwlastresptime : -1);
					tpl_printf(vars, TPLADD, "CLIENTIDLESECS", "%d", isec);

					//load historical values from ringbuffer
					char *value = get_ecm_fullhistorystring(cl);
					tpl_addVar(vars, TPLADD, "CLIENTLASTRESPONSETIMEHIST", value);
					free_mk_t(value);

					tpl_addVar(vars, TPLAPPEND, "APISTATUSBITS", tpl_getTpl(vars, "APISTATUSBIT"));
				}
			}
		}
		cs_readunlock(__func__, &clientlist_lock);
		return tpl_getTpl(vars, "APISTATUS");
	}
	else if(strcmp(getParam(params, "part"), "readerstats") == 0)
	{
		if(strcmp(getParam(params, "label"), ""))
		{
			struct s_reader *rdr = get_reader_by_label(getParam(params, "label"));
			if(rdr)
			{
				return send_ncam_reader_stats(vars, params, apicall);
			}
			else
			{
				//Send Errormessage
				tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "reader not exist");
				return tpl_getTpl(vars, "APIERROR");
			}
		}
		else
		{
			//Send Errormessage
			tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "no reader selected");
			return tpl_getTpl(vars, "APIERROR");
		}
	}
#if defined(WITH_SENDCMD) && defined(READER_VIDEOGUARD)
	else if(strcmp(getParam(params, "part"), "sendcmd") == 0)
	{
		if(cfg.http_readonly)
		{
			tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "API is in readonly mode");
			return tpl_getTpl(vars, "APIERROR");
		}
		if(strcmp(getParam(params, "label"), ""))
		{
			struct s_reader *rdr = get_reader_by_label(getParam(params, "label"));
			if(rdr)
			{
				char api_msg[150];
				char *cmd_str = getParam(params, "cmd");
				size_t rawlen = cs_strlen(cmd_str);
				if(rawlen == 0)
				{
					tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "Missing parameter 'cmd'!");
					return tpl_getTpl(vars, "APIERROR");
				}
				if((rawlen & 1) != 0)
				{
					tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "'cmd' has not been sent due to wrong value!");
					return tpl_getTpl(vars, "APIERROR");
				}
				CMD_PACKET *cmd_pack = NULL;
				if(rawlen / 2 > sizeof(cmd_pack->cmd))
				{
					snprintf(api_msg, sizeof(api_msg), "Command would exceed %lu bytes!", (long unsigned int)sizeof(cmd_pack->cmd));
					tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", api_msg);
					return tpl_getTpl(vars, "APIERROR");
				}
				struct s_client *cl = rdr->client;
				if(!(rdr->enable == 1 && cl && cl->typ == 'r'))
				{
					snprintf(api_msg, sizeof(api_msg), "Reader '%s' is not suitable!", xml_encode(vars, rdr->label));
					tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", api_msg);
					return tpl_getTpl(vars, "APIERROR");
				}

				if(!cs_malloc(&cmd_pack, sizeof(CMD_PACKET)))
				{
					tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "cs_malloc failed!");
					return tpl_getTpl(vars, "APIERROR");
				}
				struct s_client *webif_client = cur_client();
				webif_client->grp = ~(group_t)0;  // access all readers

				memset(cmd_pack, 0, sizeof(CMD_PACKET));
				cmd_pack->client = webif_client;
				cmd_pack->cmdlen = (int16_t)(rawlen / 2);

				if(key_atob_l(cmd_str, cmd_pack->cmd, cmd_pack->cmdlen * 2))
				{
					NULLFREE(cmd_pack);
					tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "'cmd' has not been sent due to wrong value!");
					return tpl_getTpl(vars, "APIERROR");
				}

				add_job(cl, ACTION_READER_SENDCMD, cmd_pack, sizeof(CMD_PACKET));
				tpl_addVar(vars, TPLADD, "APICONFIRMMESSAGE", "command sent");
				return tpl_getTpl(vars, "APICONFIRMATION");
			}
			else
			{
				//Send Errormessage
				tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "no such reader");
				return tpl_getTpl(vars, "APIERROR");
			}
		}
		else
		{
			//Send Errormessage
			tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "no reader selected");
			return tpl_getTpl(vars, "APIERROR");
		}
	}
#endif
	else if(strcmp(getParam(params, "part"), "shutdown") == 0)
	{
		if((strcmp(strtolower(getParam(params, "action")), "restart") == 0) ||
				(strcmp(strtolower(getParam(params, "action")), "shutdown") == 0))
		{
			if(!cfg.http_readonly)
			{
				return send_ncam_shutdown(vars, f, params, apicall, keepalive, extraheader);
			}
			else
			{
				tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "webif readonly mode");
				return tpl_getTpl(vars, "APIERROR");
			}
		}
		else
		{
			tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "missing parameter action");
			return tpl_getTpl(vars, "APIERROR");
		}

	}
	else
	{
		tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "part not found");
		return tpl_getTpl(vars, "APIERROR");
	}
}

static bool webif_is_safe_image_name(const char *wanted)
{
	size_t len = cs_strlen(wanted);
	size_t i;
	if(len <= 3 || wanted[0] != 'I' || wanted[1] != 'C' || strstr(wanted, ".."))
		{ return false; }
	for(i = 0; i < len; ++i)
	{
		unsigned char c = (unsigned char)wanted[i];
		if(!(isalnum(c) || c == '_' || c == '-' || c == '.'))
			{ return false; }
	}
	return true;
}

static bool webif_is_safe_image_mime(const char *mime)
{
	const char *p;
	if(!mime || strncasecmp(mime, "image/", 6) != 0 || mime[6] == '\0')
		{ return false; }
	for(p = mime + 6; *p; ++p)
	{
		unsigned char c = (unsigned char)*p;
		if(!(isalnum(c) || c == '-' || c == '+' || c == '.'))
			{ return false; }
	}
	return true;
}

static char *send_ncam_image(struct templatevars * vars, FILE * f, struct uriparams * params, char *image, time_t modifiedheader, uint32_t etagheader, char *extraheader)
{
	char *wanted;
	if(image == NULL) { wanted = getParam(params, "i"); }
	else { wanted = image; }
	if(webif_is_safe_image_name(wanted))
	{
		if(etagheader == 0)
		{
			int8_t disktpl = 0;
			char *tpl_path;
			tpl_path = cfg.http_piconpath? cfg.http_piconpath : cfg.http_tpl;

			if(tpl_path)
			{
				char path[255];
				struct stat st;
				if(cs_strlen(tpl_getTplPath(wanted, tpl_path, path, 255)) > 0 && stat(path, &st) == 0 && S_ISREG(st.st_mode))
				{
					disktpl = 1;
					if(modifiedheader > 0 && (time_t)st.st_mtime <= modifiedheader)
					{
						send_header304(f, extraheader);
						return "1";
					}
				}
			}
			if(disktpl == 0 && modifiedheader > 0 && first_client->login <= modifiedheader)
			{
				send_header304(f, extraheader);
				return "1";
			}
		}
		char *header = strstr(tpl_getTpl(vars, wanted), "data:");
		if(header != NULL)
		{
			char *ptr = header + 5;
			while(ptr[0] != ';' && ptr[0] != '\0') { ++ptr; }
			if(ptr[0] != '\0' && ptr[1] != '\0') { ptr[0] = '\0'; }
			else { return "0"; }
			if(!webif_is_safe_image_mime(header + 5)) { return "0"; }
			ptr = strstr(ptr + 1, "base64,");
			if(ptr != NULL)
			{
				int32_t len = b64decode((uint8_t *)ptr + 7);
				if(len > 0)
				{
					if((uint32_t)crc32(0L, (uint8_t *)ptr + 7, len) == etagheader)
					{
						send_header304(f, extraheader);
					}
					else
					{
						send_headers(f, 200, "OK", extraheader, header + 5, 1, len, ptr + 7, 0);
						webif_write_raw(ptr + 7, f, len);
					}
					return "1";
				}
			}
		}
	}
	// Return file not found
	const char *not_found = "File not found.\n";
	send_headers(f, 404, "Not Found", extraheader, "text/plain", 0, cs_strlen(not_found), (char *)not_found, 0);
	webif_write_raw((char *)not_found, f, cs_strlen(not_found));
	return "1";
}

static char *send_ncam_robots_txt(FILE * f)
{
	const char *content = "User-agent: *\nDisallow: /\n";
	send_headers(f, 200, "OK", NULL, "text/plain", 0, cs_strlen(content), (char *)content, 0);
	webif_write_raw((char *)content, f, cs_strlen(content));
	return "1";
}

static char *send_ncam_graph(struct templatevars * vars)
{
	return tpl_getTpl(vars, "GRAPH");
}

#ifdef MODULE_GHTTP
static bool ghttp_autoconf(struct templatevars * vars, struct uriparams * params)
{
	int8_t i = 0;
	struct s_reader *rdr;
	char *name = getParam(params, "gacname");
	if(cs_strlen(name) < 3)
	{
		tpl_addMsg(vars, "Invalid host name!");
		return false;
	}

	cs_writelock(__func__, &readerlist_lock);
	LL_ITER itr = ll_iter_create(configured_readers);
	while((rdr = ll_iter_next(&itr)))
		if(rdr->ph.num == R_GHTTP) { i++; } // count existing ghttp readers

	while(i < 3) // if less than 3, add more
	{
		char lbl[128];
		snprintf(lbl, sizeof(lbl), "%s%d", "ghttp", i + 1);
		cs_log("GHttp autoconf: adding reader %s", lbl);
		struct s_reader *newrdr;
		if(!cs_malloc(&newrdr, sizeof(struct s_reader)))
		{
			cs_writeunlock(__func__, &readerlist_lock);
			tpl_addMsg(vars, "Create reader failed!");
			return false;
		};
		newrdr->typ = R_GHTTP;
		cs_strncpy(newrdr->label, lbl, sizeof(newrdr->label));
		module_reader_set(newrdr);
		reader_set_defaults(newrdr);
		newrdr->enable = 0;
		newrdr->grp = 1;
		ll_append(configured_readers, newrdr);
		i++;
	}
	cs_writeunlock(__func__, &readerlist_lock);

	uint16_t port = 0;
	char *str = strstr(name, ":");
	if(str)
	{
		port = atoi(str + 1);
		str[0] = '\0';
	}

	LLIST *to_remove = ll_create("ghttp-remove");
	struct s_reader *to_restart[3] = { NULL, NULL, NULL };
	int8_t restart_cnt = 0;

	i = 0;
	cs_readlock(__func__, &readerlist_lock);
	itr = ll_iter_create(configured_readers);
	while((rdr = ll_iter_next(&itr)))
	{
		if(rdr->ph.num == R_GHTTP)
		{
			if(i > 2)   // remove superflous
			{
				if(to_remove) { ll_append(to_remove, rdr); }
			}
			else     // reconfigure the 3 first ghttp readers
			{
				cs_log("GHttp autoconf: reconfiguring reader %s", rdr->label);
				snprintf(rdr->label, sizeof(rdr->label), "%s%d", "ghttp", i + 1);
				rdr->r_port = port;
				rdr->enable = 1;
				rdr->ghttp_use_ssl = 0;
#ifdef WITH_SSL
				rdr->ghttp_use_ssl = 1;
#endif
				if(rdr->grp < 1) { rdr->grp = 1; }
				cs_strncpy(rdr->r_usr, getParam(params, "gacuser"), sizeof(rdr->r_usr));
				cs_strncpy(rdr->r_pwd, getParam(params, "gacpasswd"), sizeof(rdr->r_pwd));
				if(i == 0) { cs_strncpy(rdr->device, name, sizeof(rdr->device)); }
				else
				{
					if(!strstr(name, "."))
						{ snprintf(rdr->device, sizeof(rdr->device), "%s%d", name, i); } // name, name1, name2
					else { cs_strncpy(rdr->device, name, sizeof(rdr->device)); }
					// . in the name = assume full hostname = use same for all 3 readers
				}
				if(i == 2) { rdr->fallback = 1; }
				else { rdr->fallback = 0; }
				to_restart[restart_cnt++] = rdr;
				i++;
			}
		}
	}
	cs_readunlock(__func__, &readerlist_lock);

	if(to_remove)
	{
		itr = ll_iter_create(to_remove);
		while((rdr = ll_iter_next(&itr)))
		{
			cs_log("GHttp autoconf: removing reader %s", rdr->label);
			inactivate_reader(rdr);
			cs_writelock(__func__, &readerlist_lock);
			ll_remove(configured_readers, rdr);
			cs_writeunlock(__func__, &readerlist_lock);
			free_reader(rdr);
		}
		ll_destroy(&to_remove);
	}

	cs_log("GHttp autoconf: Saving %d readers", i);
	if(write_server() != 0) { tpl_addMsg(vars, "Write Config failed!"); }
	for(i = 0; i < restart_cnt; i++)
	{
		restart_cardreader(to_restart[i], 1);
	}
	return true;
}

static char *send_ncam_ghttp(struct templatevars * vars, struct uriparams * params, int8_t apicall)
{
	if(strcmp(strtolower(getParam(params, "action")), "autoconf") == 0)
	{
		if(cfg.http_readonly)
		{
			if(apicall)
			{
				tpl_addVar(vars, TPLADD, "APIERRORMESSAGE", "API is in readonly mode");
				return tpl_getTpl(vars, "APIERROR");
			}
			webif_deny_readonly(vars);
			return tpl_getTpl(vars, "PREAUTOCONF");
		}
		if(!apicall)
		{
			bool missing = false;
			if(cs_strlen(getParam(params, "gacuser")) == 0)
			{
				tpl_addVar(vars, TPLADD, "USERREQ", "<FONT COLOR='red'>(Required)</FONT>");
				missing = true;
			}
			else { tpl_addVar(vars, TPLADD, "GACUSER", xml_encode(vars, getParam(params, "gacuser"))); }
			if(cs_strlen(getParam(params, "gacpasswd")) == 0)
			{
				tpl_addVar(vars, TPLADD, "PWDREQ", "<FONT COLOR='red'>(Required)</FONT>");
				missing = true;
			}
			else { tpl_addVar(vars, TPLADD, "GACPASSWD", xml_encode(vars, getParam(params, "gacpasswd"))); }
			if(cs_strlen(getParam(params, "gacname")) == 0)
			{
				tpl_addVar(vars, TPLADD, "NAMEREQ", "<FONT COLOR='red'>(Required)</FONT>");
				missing = true;
			}
			else { tpl_addVar(vars, TPLADD, "GACNAME", xml_encode(vars, getParam(params, "gacname"))); }
			if(missing) { return tpl_getTpl(vars, "PREAUTOCONF"); }
			cs_log("GHttp autoconf requested by WebIF from %s", cs_inet_ntoa(GET_IP()));
		}
		else
		{
			tpl_addVar(vars, TPLADD, "APICONFIRMMESSAGE", "autoconf");
			cs_log("GHttp autoconf requested by XMLApi from %s", cs_inet_ntoa(GET_IP()));
		}

		if(ghttp_autoconf(vars, params))
		{
			tpl_printf(vars, TPLADD, "REFRESHTIME", "%d", 3);
			tpl_addVar(vars, TPLADD, "REFRESH", tpl_getTpl(vars, "REFRESH"));
			tpl_printf(vars, TPLADD, "SECONDS", "%d", 3);
			if(apicall) { return tpl_getTpl(vars, "APICONFIRMATION"); }
			else { return tpl_getTpl(vars, "AUTOCONF"); }
		}
		else { return tpl_getTpl(vars, "PREAUTOCONF"); } // something failed

	}
	else
	{
		if(cs_strlen(getParam(params, "token")) > 0) // parse autoconf token
		{
			char *token = getParam(params, "token");
			int32_t len = b64decode((uint8_t *)token);
			if(len > 0)
			{
				token[len] = '\0';
				struct uriparams tokenprms;
				tokenprms.paramcount = 0;
				parseParams(&tokenprms, token);
				if(cs_strlen(getParam(&tokenprms, "u")) > 0)
				{
					tpl_addVar(vars, TPLADD, "GACUSER", xml_encode(vars, getParam(&tokenprms, "u")));
					tpl_addVar(vars, TPLADD, "USERRDONLY", "readonly");
				}
				if(cs_strlen(getParam(&tokenprms, "p")) > 0)
				{
					tpl_addVar(vars, TPLADD, "GACPASSWD", xml_encode(vars, getParam(&tokenprms, "p")));
					tpl_addVar(vars, TPLADD, "PWDRDONLY", "readonly");
				}
				if(cs_strlen(getParam(&tokenprms, "n")) > 0)
				{
					tpl_addVar(vars, TPLADD, "GACNAME", xml_encode(vars, getParam(&tokenprms, "n")));
					tpl_addVar(vars, TPLADD, "NAMERDONLY", "readonly");
				}
			}
		}
		return tpl_getTpl(vars, "PREAUTOCONF");
	}
}
#endif

static int8_t check_httpip(IN_ADDR_T addr)
{
	int8_t i = 0;
	// check all previously dyndns resolved addresses
	for(i = 0; i < MAX_HTTP_DYNDNS; i++)
	{
		if(IP_ISSET(cfg.http_dynip[i]) && IP_EQUAL(cfg.http_dynip[i], addr))
			{ return 1; }
	}
	return 0;
}

static int8_t check_httpdyndns(IN_ADDR_T addr)
{

	// check all previously dyndns resolved addresses
	if(check_httpip(addr))
		{ return 1; }

	// we are not ok, so resolve all dyndns entries into IP's - maybe outdated IP's

	if(cfg.http_dyndns[0][0])
	{
		int8_t i = 0;
		for(i = 0; i < MAX_HTTP_DYNDNS; i++)
		{
			if(cfg.http_dyndns[i][0])
			{
				cs_resolve((const char *)cfg.http_dyndns[i], &cfg.http_dynip[i], NULL, NULL);
				cs_log_dbg(D_TRACE, "WebIf: httpdyndns [%d] resolved %s to %s ", i, (char *)cfg.http_dyndns[i], cs_inet_ntoa(cfg.http_dynip[i]));
			}
		}
	}
	else
	{
		cs_log_dbg(D_TRACE, "WebIf: No dyndns addresses found");
		return 0;
	}

	// again check all dyndns resolved addresses
	if(check_httpip(addr))
		{ return 1; }

	return 0;
}

static int8_t check_valid_origin(IN_ADDR_T addr)
{

	// check whether requesting IP is in allowed IP ranges
	if(check_ip(cfg.http_allowed, addr))
		{ return 1; }

	// we havn't found the requesting IP in allowed range. So we check for allowed httpdyndns as last chance
	if(cfg.http_dyndns[0][0])
	{
		int8_t ok;
		ok = check_httpdyndns(addr);
		return ok;
	}
	return 0;
}

/*
 * Validate HTTP request framing and determine whether a complete request has
 * been buffered. Returns 1 when complete (setting *frame_len to the exact
 * byte length of the framed request), 0 when more data is needed, or -1 on
 * malformed/unsupported framing.
 */
static int8_t check_request(const char *result, int32_t readen, int32_t max_request_size, int32_t *frame_len)
{
	if(readen <= 0) { return 0; }

	const char *header_end = strstr(result, "\r\n\r\n");
	if(header_end == NULL)
	{
		if(memchr(result, '\0', readen) != NULL) { return -1; }
		return 0;
	}

	const char *first_crlf = strstr(result, "\r\n");
	if(first_crlf == NULL || first_crlf == result) { return -1; }

	size_t reqline_len = (size_t)(first_crlf - result);
	if(memchr(result, '\r', reqline_len) != NULL || memchr(result, '\n', reqline_len) != NULL)
		{ return -1; }

	const char *sp1 = memchr(result, ' ', reqline_len);
	if(!sp1 || sp1 == result) { return -1; }
	const char *sp2 = memchr(sp1 + 1, ' ', (size_t)(first_crlf - (sp1 + 1)));
	if(!sp2 || sp2 == sp1 + 1 || sp2 + 1 >= first_crlf) { return -1; }

	int8_t is_post = ((size_t)(sp1 - result) == 4 && memcmp(result, "POST", 4) == 0);
	int8_t has_cl = 0;
	int32_t content_length = 0;

	const char *line = first_crlf + 2;
	while(line < header_end)
	{
		const char *line_end = strstr(line, "\r\n");
		if(!line_end || line_end > header_end) { return -1; }

		size_t line_len = (size_t)(line_end - line);
		if(memchr(line, '\r', line_len) != NULL || memchr(line, '\n', line_len) != NULL)
			{ return -1; }

		if(line_len >= 18 && strncasecmp(line, "Transfer-Encoding:", 18) == 0)
			{ return -1; }

		if(line_len >= 15 && strncasecmp(line, "Content-Length:", 15) == 0)
		{
			const char *p = line + 15;
			const char *end = line_end;
			while(p < end && (*p == ' ' || *p == '\t')) { p++; }
			while(end > p && (end[-1] == ' ' || end[-1] == '\t')) { end--; }
			if(p == end) { return -1; }

			int32_t parsed = 0;
			for(; p < end; p++)
			{
				if(*p < '0' || *p > '9') { return -1; }
				int32_t digit = *p - '0';
				if(digit > max_request_size || parsed > (max_request_size - digit) / 10) { return -1; }
				parsed = parsed * 10 + digit;
			}
			if(has_cl && parsed != content_length) { return -1; }
			has_cl = 1;
			content_length = parsed;
		}
		line = line_end + 2;
	}
	int32_t header_len = (int32_t)((header_end + 4) - result);
	if(is_post)
	{
		if(!has_cl || content_length > max_request_size - header_len) { return -1; }
		if(readen - header_len < content_length) { return 0; }
		*frame_len = header_len + content_length;
		return 1;
	}

	if(has_cl && content_length > 0) { return -1; }
	*frame_len = header_len;
	return 1;
}

/* Keep retries and partial reads within one monotonic deadline. */
static int32_t webif_remaining_ms(const struct timespec *deadline)
{
	struct timespec now;
	if(clock_gettime(CLOCK_MONOTONIC, &now) != 0) { return -1; }
	int64_t remaining = (int64_t)(deadline->tv_sec - now.tv_sec) * 1000
		+ (deadline->tv_nsec - now.tv_nsec) / 1000000;
	return remaining > 0 ? remaining : 0;
}

static int32_t webif_wait(int32_t fd, short events, const struct timespec *deadline)
{
	struct pollfd pfd = { .fd = fd, .events = events };
	for(;;)
	{
		int32_t remaining = webif_remaining_ms(deadline);
		if(remaining <= 0) { return -1; }
		int32_t rc = poll(&pfd, 1, remaining);
		if(rc < 0 && (errno == EINTR || errno == EAGAIN)) { continue; }
		return rc > 0 ? 0 : -1;
	}
}

#ifdef WITH_SSL
/* Return 0 only for a TLS error eligible for the existing plain-HTTP fallback. */
static int32_t webif_ssl_accept(SSL *ssl, int32_t fd)
{
	struct timespec deadline;
	int32_t flags = fcntl(fd, F_GETFL, 0), ok = -1;
	if(flags < 0 || clock_gettime(CLOCK_MONOTONIC, &deadline) != 0
		|| fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { return -1; }
	deadline.tv_sec += 10;

	while(webif_remaining_ms(&deadline) > 0)
	{
		ERR_clear_error();
		errno = 0;
		int32_t rc = SSL_accept(ssl);
		if(rc == 1)
		{
			ok = webif_remaining_ms(&deadline) > 0 ? 1 : -1;
			break;
		}
		int32_t err = SSL_get_error(ssl, rc);
		if(err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
		{
			if(err == SSL_ERROR_SYSCALL && errno == EINTR) { continue; }
			ok = 0;
			break;
		}
		if(webif_wait(fd, err == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN, &deadline) < 0)
			{ break; }
	}
	if(fcntl(fd, F_SETFL, flags) < 0) { return -1; }
	return ok;
}
#endif

static int32_t readRequest(FILE * f, IN_ADDR_T in, char **result, int8_t forcePlain)
{
	int32_t n, bufsize = 0, frame_len = 0, ret = -1;
	size_t bufcap = 0;
	int32_t fd;
	int8_t allocation_failed = 0;
	struct timespec deadline;
	int32_t max_request_size = cfg.http_max_request_size > 0 ? cfg.http_max_request_size : 102400;
	if(max_request_size > INT32_MAX - 1) { max_request_size = INT32_MAX - 1; }
	char buf2[1024];
#ifdef WITH_SSL
	int8_t is_ssl = 0;
	if(ssl_active && !forcePlain)
		{ is_ssl = 1; }
	fd = is_ssl ? SSL_get_fd((SSL *)f) : fileno(f);
#else
	fd = fileno(f);
#endif
	int32_t flags = fcntl(fd, F_GETFL, 0);
	if(flags < 0 || clock_gettime(CLOCK_MONOTONIC, &deadline) != 0
		|| fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { return -1; }
	/* Each call, including subsequent keepalive requests, gets a fresh budget. */
	deadline.tv_sec += 10;

	do
	{
		if(webif_remaining_ms(&deadline) <= 0) { goto out; }
#ifdef WITH_SSL
		if(is_ssl) { ERR_clear_error(); }
#endif
		errno = 0;
		if(forcePlain)
			{ n = read(fileno(f), buf2, sizeof(buf2)); }
		else
			{ n = webif_read(buf2, sizeof(buf2), f); }
		if(n <= 0)
		{
#ifdef WITH_SSL
			if(is_ssl)
			{
				int32_t err = SSL_get_error((SSL *)f, n);
				if(err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
				{
					if(webif_wait(fd, err == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN, &deadline) < 0)
						{ goto out; }
					continue;
				}
				if(err == SSL_ERROR_SYSCALL && errno == EINTR) { continue; }
				if(errno != ECONNRESET)
				{
					int32_t errcode = ERR_peek_error();
					char errstring[128];
					ERR_error_string_n(errcode, errstring, sizeof(errstring) - 1);
					cs_log_dbg(D_TRACE, "WebIf: read error ret=%d (%d%s%s)", n, err, errcode ? " " : "", errcode ? errstring : "");
				}
				goto out;
			}
#endif
			if(n < 0 && errno == EINTR) { continue; }
			if(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			{
				if(webif_wait(fd, POLLIN, &deadline) < 0) { goto out; }
				continue;
			}
			if(errno != ECONNRESET)
				{ cs_log_dbg(D_TRACE, "WebIf: read error ret=%d (errno=%d %s)", n, errno, strerror(errno)); }
			goto out;
		}
		if(webif_remaining_ms(&deadline) <= 0) { goto out; }
		if(n > max_request_size - bufsize)
		{
			cs_log("error: too much data received from %s (> %d)", cs_inet_ntoa(in), max_request_size);
			goto out;
		}
		{
			size_t needed = (size_t)bufsize + (size_t)n + 1;
			if(needed > bufcap)
			{
				size_t max_cap = (size_t)max_request_size + 1;
				size_t new_cap = bufcap ? bufcap * 2 : 4096;
				if(new_cap < needed) { new_cap = needed; }
				if(new_cap > max_cap) { new_cap = max_cap; }
				if(!cs_realloc(result, new_cap))
				{
					allocation_failed = 1;
					goto out;
				}
				bufcap = new_cap;
			}
		}

		memcpy(*result + bufsize, buf2, n);
		bufsize += n;
		(*result)[bufsize] = '\0';

#if defined(WITH_EMU) || defined(READER_JET) || defined(READER_STREAMGUARD) || defined(READER_TONGFANG)
		if(bufsize > 204800) // max request size 200kb
#else
		if(forcePlain)
#endif
		{
			char *hend = strstr(*result, "\r\n\r\n");
			if(hend != NULL)
			{
				ret = (int32_t)((hend + 4) - *result);
				(*result)[ret] = '\0';
				break;
			}
			if(memchr(*result, '\0', bufsize) != NULL) { goto out; }
			continue;
		}

		int8_t req_state = check_request(*result, bufsize, max_request_size, &frame_len);
		if(req_state < 0)
		{
			cs_log_dbg(D_TRACE, "WebIf: malformed HTTP request from %s", cs_inet_ntoa(in));
			goto out;
		}
		if(req_state > 0)
		{
			(*result)[frame_len] = '\0';
			ret = frame_len;
			break;
		}
	} while(1);
out:
	/* Response writes retain the existing blocking socket timeout profile. */
	if(fcntl(fd, F_SETFL, flags) < 0) { ret = -1; }
	if(ret < 0) { NULLFREE(*result); }
	if(allocation_failed) { send_error500(f); }
	return ret;
}
enum webif_page
{
	WEBIF_PAGE_UNKNOWN = -1,
	WEBIF_PAGE_CONFIG,
	WEBIF_PAGE_READERS,
	WEBIF_PAGE_ENTITLEMENTS,
	WEBIF_PAGE_STATUS,
	WEBIF_PAGE_USERCONFIG,
	WEBIF_PAGE_READERCONFIG,
	WEBIF_PAGE_SERVICES,
	WEBIF_PAGE_USER_EDIT,
	WEBIF_PAGE_CSS,
	WEBIF_PAGE_SERVICES_EDIT,
	WEBIF_PAGE_SAVETEMPLATES,
	WEBIF_PAGE_SHUTDOWN,
	WEBIF_PAGE_SCRIPT,
	WEBIF_PAGE_SCANUSB,
	WEBIF_PAGE_FILES,
	WEBIF_PAGE_READERSTATS,
	WEBIF_PAGE_FAILBAN,
	WEBIF_PAGE_JS,
	WEBIF_PAGE_API_HTML,
	WEBIF_PAGE_IMAGE,
	WEBIF_PAGE_FAVICON,
	WEBIF_PAGE_GRAPH,
	WEBIF_PAGE_API_XML,
	WEBIF_PAGE_CACHEEX,
	WEBIF_PAGE_API_JSON,
	WEBIF_PAGE_EMM,
	WEBIF_PAGE_EMM_RUNNING,
	WEBIF_PAGE_ROBOTS,
	WEBIF_PAGE_GHTTP,
	WEBIF_PAGE_LOGPOLL,
	WEBIF_PAGE_JQUERY,
	WEBIF_PAGE_COUNT
};

static bool is_api_page(enum webif_page page)
{
	return page == WEBIF_PAGE_API_HTML || page == WEBIF_PAGE_API_XML || page == WEBIF_PAGE_API_JSON;
}

static bool webif_is_valid_jsonp_callback(const char *cb)
{
	size_t len = cs_strlen(cb);
	size_t i;
	if(len == 0 || len > 64) { return false; }
	for(i = 0; i < len; ++i)
	{
		unsigned char c = (unsigned char)cb[i];
		if(i == 0 || cb[i - 1] == '.')
		{
			if(!(isalpha(c) || c == '_' || c == '$')) { return false; }
		}
		else if(c == '.')
		{
			if(i + 1 >= len) { return false; }
		}
		else if(!(isalnum(c) || c == '_' || c == '$'))
		{
			return false;
		}
	}
	return true;
}

static bool webif_is_mutating_request(const char *method, enum webif_page pgidx, struct uriparams *params)
{
	const char *action;
	const char *button;
	const char *part;

	if(strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0)
		{ return true; }

	switch(pgidx)
	{
	case WEBIF_PAGE_SAVETEMPLATES:
	case WEBIF_PAGE_SCRIPT:
	case WEBIF_PAGE_EMM_RUNNING:
	case WEBIF_PAGE_GHTTP:
		return true;
	default:
		break;
	}

	action = getParam(params, "action");
	if(action[0] != '\0' && strcmp(action, "edit") != 0)
		{ return true; }

	button = getParam(params, "button");
	if(button[0] != '\0' && pgidx != WEBIF_PAGE_ENTITLEMENTS)
		{ return true; }

	if(getParam(params, "clear")[0] != '\0'
		|| getParam(params, "stoplog")[0] != '\0'
		|| getParam(params, "stopusrlog")[0] != '\0'
		|| getParam(params, "debug")[0] != '\0')
		{ return true; }

	if(pgidx == WEBIF_PAGE_API_XML || pgidx == WEBIF_PAGE_API_JSON)
	{
		part = getParam(params, "part");
		if(strcmp(part, "sendcmd") == 0
			|| strcmp(part, "shutdown") == 0
			|| strcmp(part, "restart") == 0
			|| strcmp(part, "reload") == 0)
			{ return true; }
	}

	return false;
}

static int32_t process_request(FILE * f, IN_ADDR_T in)
{
	int32_t ok = 0;
	int8_t *keepalive = (int8_t *)pthread_getspecific(getkeepalive);
	IN_ADDR_T addr = GET_IP();

	do
	{
#ifdef WITH_SSL
		if(!ssl_active && *keepalive) { fflush(f); }
#else
		if(*keepalive) { fflush(f); }
#endif

		// at this point we do all checks related origin IP, ranges and dyndns stuff
		ok = check_valid_origin(addr);
		cs_log_dbg(D_TRACE, "WebIf: Origin checked. Result: access from %s => %s", cs_inet_ntoa(addr), (!ok) ? "forbidden" : "allowed");

		// based on the failed origin checks we send a 403 to calling browser
		if(!ok)
		{
			send_error(f, 403, "Forbidden", NULL, "Access denied.", 0);
			cs_log("unauthorized access from %s - invalid ip or dyndns", cs_inet_ntoa(addr));
			return 0;
		}
		int32_t authok = 0;
		char expectednonce[(MD5_DIGEST_LENGTH * 2) + 1], opaque[(MD5_DIGEST_LENGTH * 2) + 1];
		char authheadertmp[sizeof(AUTHREALM) + sizeof(expectednonce) + sizeof(opaque) + 100];

		char *method, *path, *protocol, *str1, *saveptr1 = NULL, *authheader = NULL, *extraheader = NULL, *filebuf = NULL;
		char *pch, *tmp, *buf, *nameInUrl, subdir[32];
		/* List of possible pages */
		static const char *const pages[WEBIF_PAGE_COUNT] =
		{
			[WEBIF_PAGE_CONFIG] = "/config.html",
			[WEBIF_PAGE_READERS] = "/readers.html",
			[WEBIF_PAGE_ENTITLEMENTS] = "/entitlements.html",
			[WEBIF_PAGE_STATUS] = "/status.html",
			[WEBIF_PAGE_USERCONFIG] = "/userconfig.html",
			[WEBIF_PAGE_READERCONFIG] = "/readerconfig.html",
			[WEBIF_PAGE_SERVICES] = "/services.html",
			[WEBIF_PAGE_USER_EDIT] = "/user_edit.html",
			[WEBIF_PAGE_CSS] = "/site.css",
			[WEBIF_PAGE_SERVICES_EDIT] = "/services_edit.html",
			[WEBIF_PAGE_SAVETEMPLATES] = "/savetemplates.html",
			[WEBIF_PAGE_SHUTDOWN] = "/shutdown.html",
			[WEBIF_PAGE_SCRIPT] = "/script.html",
			[WEBIF_PAGE_SCANUSB] = "/scanusb.html",
			[WEBIF_PAGE_FILES] = "/files.html",
			[WEBIF_PAGE_READERSTATS] = "/readerstats.html",
			[WEBIF_PAGE_FAILBAN] = "/failban.html",
			[WEBIF_PAGE_JS] = "/ncam.js",
			[WEBIF_PAGE_API_HTML] = "/ncamapi.html",
			[WEBIF_PAGE_IMAGE] = "/image",
			[WEBIF_PAGE_FAVICON] = "/favicon.ico",
			[WEBIF_PAGE_GRAPH] = "/graph.svg",
			[WEBIF_PAGE_API_XML] = "/ncamapi.xml",
			[WEBIF_PAGE_CACHEEX] = "/cacheex.html",
			[WEBIF_PAGE_API_JSON] = "/ncamapi.json",
			[WEBIF_PAGE_EMM] = "/emm.html",
			[WEBIF_PAGE_EMM_RUNNING] = "/emm_running.html",
			[WEBIF_PAGE_ROBOTS] = "/robots.txt",
			[WEBIF_PAGE_GHTTP] = "/ghttp.html",
			[WEBIF_PAGE_LOGPOLL] = "/logpoll.html",
			[WEBIF_PAGE_JQUERY] = "/jquery.js",
		};

		int32_t i, bufsize, len;
		enum webif_page pgidx = WEBIF_PAGE_UNKNOWN;
		uint32_t etagheader = 0;
		struct uriparams params;
		params.paramcount = 0;
		time_t modifiedheader = 0;

		bufsize = readRequest(f, in, &filebuf, 0);

		if(!filebuf || bufsize < 1)
		{
			if(!*keepalive) { cs_log_dbg(D_CLIENT, "WebIf: No data received from client %s. Closing connection.", cs_inet_ntoa(addr)); }
			return -1;
		}

		buf = filebuf;

		if((method = strtok_r(buf, " ", &saveptr1)) != NULL)
		{
			if((path = strtok_r(NULL, " ", &saveptr1)) != NULL)
			{
				if((protocol = strtok_r(NULL, "\r", &saveptr1)) == NULL)
				{
					NULLFREE(filebuf);
					return -1;
				}
			}
			else
			{
				NULLFREE(filebuf);
				return -1;
			}
		}
		else
		{
			NULLFREE(filebuf);
			return -1;
		}
		tmp = protocol + cs_strlen(protocol) + 2;
		char *req_uri = cs_strdup(path);

		pch = path;
		/* advance pointer to beginning of query string */
		while(pch[0] != '?' && pch[0] != '\0') { ++pch; }
		if(pch[0] == '?')
		{
			pch[0] = '\0';
			++pch;
		}

		nameInUrl = pch - 1;
		while(nameInUrl != path && nameInUrl[0] != '/') { --nameInUrl; }

		/* allow only alphanumeric sub-folders */
		int32_t subdirLen = nameInUrl - path;
		subdir[0] = '\0';
		if(subdirLen > 1 && subdirLen < 32)
		{
			cs_strncpy(subdir, path + 1, subdirLen);

			int32_t invalidSubdir = 0;
			for(i = 0; i < subdirLen - 1; i++)
			{
				if(!((subdir[i] >= '0' && subdir[i] <= '9')
						|| (subdir[i] >= 'a' && subdir[i] <= 'z')
						|| (subdir[i] >= 'A' && subdir[i] <= 'Z')))
				{

					invalidSubdir = 1;
					subdir[0] = '\0';
					break;
				}
			}

			if(!invalidSubdir)
			{
				subdir[subdirLen] = '\0';
#ifdef WIN32
				subdir[subdirLen - 1] = '\\';
#else
				subdir[subdirLen - 1] = '/';
#endif
			}
		}

		/* Map page to our static page definitions */
		for(i = 0; i < WEBIF_PAGE_COUNT; i++)
		{
			if(!strcmp(nameInUrl, pages[i])) { pgidx = (enum webif_page)i; }
		}

		parseParams(&params, pch);

		bool has_user = (cfg.http_user != NULL);
		bool has_pwd = (cfg.http_pwd != NULL);
		if(has_user != has_pwd)
		{
			cs_log("WebIf: access denied for %s - incomplete HTTP credentials (both httpuser and httppwd must be set)", cs_inet_ntoa(addr));
			send_error(f, 403, "Forbidden", NULL, "Access denied.", 0);
			NULLFREE(req_uri);
			NULLFREE(filebuf);
			return 0;
		}
		if(!has_user && !has_pwd)
			{ authok = 1; }

		const char *req_host = NULL, *req_origin = NULL, *req_fetch_site = NULL;
		bool csrf_header_dup = false;

		for(str1 = strtok_r(tmp, "\n", &saveptr1); str1; str1 = strtok_r(NULL, "\n", &saveptr1))
		{
			len = cs_strlen(str1);
			if(len > 0 && str1[len - 1] == '\r')
			{
				str1[len - 1] = '\0';
				--len;
			}
			if(len == 0)
			{
				if(strcmp(method, "POST") == 0 && saveptr1)
				{
					parseParams(&params, saveptr1);
				}
				break;
			}
			if(len >= 5 && strncasecmp(str1, "Host:", 5) == 0)
			{
				if(req_host) { csrf_header_dup = true; }
				else { req_host = str1 + 5; }
			}
			else if(len >= 7 && strncasecmp(str1, "Origin:", 7) == 0)
			{
				if(req_origin) { csrf_header_dup = true; }
				else { req_origin = str1 + 7; }
			}
			else if(len >= 15 && strncasecmp(str1, "Sec-Fetch-Site:", 15) == 0)
			{
				if(req_fetch_site) { csrf_header_dup = true; }
				else { req_fetch_site = str1 + 15; }
			}
			else if(!authok && len > 50 && strncasecmp(str1, "Authorization:", 14) == 0 && strstr(str1, "Digest") != NULL)
			{
				if(cs_dblevel & D_CLIENT)
				{
					if(cs_realloc(&authheader, len + 1))
						{ cs_strncpy(authheader, str1, len + 1); }
				}
				authok = check_auth(str1, method, req_uri ? req_uri : path, addr, expectednonce, opaque);
			}
			else if(len > 40 && strncasecmp(str1, "If-Modified-Since:", 18) == 0)
			{
				modifiedheader = parse_modifiedsince(str1);
			}
			else if(len > 20 && strncasecmp(str1, "If-None-Match:", 14) == 0)
			{
				for(pch = str1 + 14; pch[0] != '"' && pch[0] != '\0'; ++pch) { ; }
				if(cs_strlen(pch) > 5) { etagheader = (uint32_t)strtoul(++pch, NULL, 10); }
			}
			else if(len > 12 && strncasecmp(str1, "Connection: Keep-Alive", 22) == 0 && strcmp(method, "POST"))
			{
				*keepalive = 1;
			}
		}
		NULLFREE(req_uri);

		if(webif_is_mutating_request(method, pgidx, &params)
			&& (csrf_header_dup || !webif_check_csrf_origin(req_host, req_origin, req_fetch_site)))
		{
			cs_log("WebIf: blocked cross-site %s request to %s from %s (Origin=%s Sec-Fetch-Site=%s)",
				method, nameInUrl, cs_inet_ntoa(addr),
				req_origin ? req_origin : "-",
				req_fetch_site ? req_fetch_site : "-");
			*keepalive = 0;
			send_error(f, 403, "Forbidden", NULL, "Cross-site request blocked.", 0);
			NULLFREE(authheader);
			NULLFREE(filebuf);
			return 0;
		}

		if(has_user && has_pwd)
		{
			if(!authok || cs_strlen(opaque) != MD5_DIGEST_LENGTH * 2) { calculate_opaque(addr, opaque); }
			if(authok != 2)
			{
				if(!authok)
				{
					if(authheader)
					{
						cs_log_dbg(D_CLIENT, "WebIf: Received wrong auth header from %s:", cs_inet_ntoa(addr));
						cs_log_dbg(D_CLIENT, "%s", authheader);
					}
					else
						{ cs_log_dbg(D_CLIENT, "WebIf: Received no auth header from %s.", cs_inet_ntoa(addr)); }
				}
				calculate_nonce(NULL, expectednonce, opaque);
			}
			if(authok != 1)
			{
				snprintf(authheadertmp, sizeof(authheadertmp), "WWW-Authenticate: Digest algorithm=\"MD5\", realm=\"%s\", qop=\"auth\", opaque=\"%s\", nonce=\"%s\"", AUTHREALM, opaque, expectednonce);
				if(authok == 2)
				{
					cs_strncpy(authheadertmp + cs_strlen(authheadertmp), ", stale=true", 13);
				}
			}
			else
			{
				snprintf(authheadertmp, sizeof(authheadertmp), "Authentication-Info: nextnonce=\"%s\"", expectednonce);
			}

			extraheader = authheadertmp;

			if(authok != 1)
			{
				char *msg = "Access denied.\n";
				send_headers(f, 401, "Unauthorized", extraheader, "text/html", 0, cs_strlen(msg), msg, 0);
				webif_write(msg, f);
				NULLFREE(authheader);
				NULLFREE(filebuf);
				if(*keepalive) {
					continue;
				} else {
					return 0;
				}
			}
			NULLFREE(authheader);
		}
		else
		{
			NULLFREE(authheader);
		}

		/*build page*/
		if(pgidx == WEBIF_PAGE_CSS)
		{
			send_file(f, "CSS", subdir, modifiedheader, etagheader, extraheader);
		}
		else if(pgidx == WEBIF_PAGE_JS)
		{
			send_file(f, "JS", subdir, modifiedheader, etagheader, extraheader);
		}
		else if(pgidx == WEBIF_PAGE_JQUERY)
		{
			send_file(f, "JQ", subdir, modifiedheader, etagheader, extraheader);
		}
		else if(pgidx == WEBIF_PAGE_FILES && streq(getParam(&params, "action"), "download"))
		{
			send_ncam_file_download(f, &params, extraheader, keepalive);
		}
		else
		{
			time_t t;
			struct templatevars *vars = tpl_create();
			if(vars == NULL)
			{
				send_error500(f);
				NULLFREE(filebuf);
				return 0;
			}

			tpl_addVar(vars, TPLADD, "SUBDIR", subdir);

			struct tm lt, st;
			time(&t);

			localtime_r(&t, &lt);

			tpl_addVar(vars, TPLADD, "CS_VERSION", CS_VERSION);
			tpl_addVar(vars, TPLADD, "CS_REVISION", CS_REVISION);
			if(cs_strlen(CS_GIT_VERSION) >= 6)
			{
				tpl_printf(vars, TPLADD, "GIT_VERSION", "commits/%s", CS_GIT_VERSION);
			}
			tpl_addVar(vars, TPLADD, "CS_DATE_BUILD", CS_DATE_BUILD);
			tpl_addVar(vars, TPLADD, "CS_TARGET", CS_TARGET);
			tpl_addVar(vars, TPLADD, "HTTPBCOLOR", cfg.http_backround_color);
			tpl_addVar(vars, TPLADD, "HTTPTCOLOR", cfg.http_text_color);
			tpl_addVar(vars, TPLADD, "HTTPNCAMLABEL", xml_encode(vars,cfg.http_ncam_label));
			if (!boxtype_is("generic"))
			{
				if (!boxname_is("generic"))
					tpl_printf(vars, TPLADD, "DETECTED_BOXTYPE", "%s (%s)", boxtype_get(), boxname_get());
				else
					tpl_addVar(vars, TPLADD, "DETECTED_BOXTYPE", boxtype_get());
			}

			if(cfg.http_locale){
				float decimal_point = 0.0;
				setlocale(LC_ALL, cfg.http_locale);
				tpl_printf(vars, TPLADD, "TMP_DECPOINT", "%.1f", decimal_point);
				tpl_addVar(vars, TPLADD, "LOCALE_DECPOINT", strstr(tpl_getVar(vars, "TMP_DECPOINT"), ",") ? ",": ".");
			}

			tpl_addVar(vars, TPLADD, "HTTP_CHARSET", cfg.http_utf8 ? "UTF-8" : "ISO-8859-1");
			if(cfg.http_picon_size > 0)
			{
				tpl_printf(vars, TPLADD, "HTTPPICONSIZEINS", "img.statususericon, img.protoicon, img.usericon, img.readericon {height:%dpx !important;max-height:%dpx !important;}", cfg.http_picon_size, cfg.http_picon_size);
			}
			if(cfg.poll_refresh > 0)
			{
				tpl_printf(vars, TPLADD, "POLLREFRESHTIME", "%d", cfg.poll_refresh);
			}
			if	(	cfg.http_refresh > 0 && 
				(((	pgidx == WEBIF_PAGE_READERS || pgidx == WEBIF_PAGE_USERCONFIG ) && !cfg.poll_refresh ) ||
				(	pgidx == WEBIF_PAGE_STATUS && ( cfg.http_status_log || !cfg.poll_refresh )) ||
					pgidx == WEBIF_PAGE_READERSTATS || pgidx == WEBIF_PAGE_CACHEEX || pgidx == WEBIF_PAGE_UNKNOWN ))
			{
				tpl_printf(vars, TPLADD, "REFRESHTIME", "%d", cfg.http_refresh);
				tpl_addVar(vars, TPLADD, "WITHQUERY", pgidx == WEBIF_PAGE_READERSTATS ? "1" : "0");
				tpl_addVar(vars, TPLADD, "REFRESH", tpl_getTpl(vars, "REFRESH"));
			}
			if(cfg.http_style)
				{ tpl_addVar(vars, TPLADD, "VIEW_STYLE", tpl_getTpl(vars, "STYLE")); }
#ifdef WEBIF_JQUERY
			tpl_printf(vars, TPLADD, "SRCJQUERY", "jquery.js?v=%s", CS_REVISION);
#else
			tpl_addVar(vars, TPLADD, "SRCJQUERY", xml_encode(vars, cfg.http_extern_jquery));
#endif

			if(picon_exists("LOGO")||cs_strlen(tpl_getTpl(vars, "IC_LOGO"))>3)
			{
				tpl_addVar(vars, TPLADD, "LOGO_INS", tpl_getTpl(vars, "LOGOBITIMG"));
			}
			else
			{
				tpl_addVar(vars, TPLADD, "LOGO_INS", tpl_getTpl(vars, "LOGOBITSVG"));
			}
			tpl_addVar(vars, TPLADD, "LOGO", tpl_getTpl(vars, "LOGOBIT"));
			tpl_printf(vars, TPLADD, "CURDATE", "%04d-%02d-%02d", lt.tm_year + 1900, lt.tm_mon + 1, lt.tm_mday);
			tpl_printf(vars, TPLADD, "CURTIME", "%02d:%02d:%02d", lt.tm_hour, lt.tm_min, lt.tm_sec);
			localtime_r(&first_client->login, &st);
			tpl_printf(vars, TPLADD, "STARTDATE", "%04d-%02d-%02d", st.tm_year + 1900, st.tm_mon + 1, st.tm_mday);
			tpl_printf(vars, TPLADD, "STARTTIME", "%02d:%02d:%02d", st.tm_hour, st.tm_min, st.tm_sec);
			tpl_printf(vars, TPLADD, "PROCESSID", "%d", getppid());
			tpl_addVar(vars, TPLADD, "RUNAS", urlencode(vars, username(first_client)));

			time_t now = time((time_t *)0);
			// API response metadata
			if(is_api_page(pgidx))
			{
				char tbuffer [30];
				strftime(tbuffer, 30, "%Y-%m-%dT%H:%M:%S%z", &st);
				tpl_addVar(vars, TPLADD, "APISTARTTIME", tbuffer);
				tpl_printf(vars, TPLADD, "APIRUNTIME", "%" PRId64, (int64_t)now - first_client->login);
				tpl_printf(vars, TPLADD, "APIREADONLY", "%d", cfg.http_readonly);
				const char *cb = getParam(&params, "callback");
				if(pgidx == WEBIF_PAGE_API_JSON && webif_is_valid_jsonp_callback(cb))
				{
					tpl_printf(vars, TPLADD, "CALLBACK", "%s(", cb);
					tpl_addVar(vars, TPLADD, "ENDBRACKET", ")");
				}

			}

			if (config_enabled(WITH_LB))
				tpl_addVar(vars, TPLADD, "LBISDEFINED", "1");

			// language code in helplink
			tpl_addVar(vars, TPLADD, "LANGUAGE", cfg.http_help_lang);
			tpl_addVar(vars, TPLADD, "RUNTIME", sec2timeformat(vars, (now - first_client->login)));
			time_t uptime = ncam_get_uptime();
			if(uptime > 0){
				tpl_printf(vars, TPLADD, "UPTIMETXT", "%s Up Time: ", strcmp(tpl_getVar(vars, "DETECTED_BOXTYPE"),"")==0 ? "System" : tpl_getVar(vars, "DETECTED_BOXTYPE"));
				tpl_addVar(vars, TPLADD, "UPTIME", sec2timeformat(vars, uptime));
			}
			tpl_addVar(vars, TPLADD, "CURIP", cs_inet_ntoa(addr));
			if(cfg.http_readonly)
				{ tpl_addVar(vars, TPLAPPEND, "BTNDISABLED", "DISABLED"); }

			i = ll_count(cfg.v_list);
			if(i > 0) { tpl_printf(vars, TPLADD, "FAILBANNOTIFIER", "<SPAN CLASS=\"span_notifier\">%d</SPAN>", i); }
			tpl_printf(vars, TPLADD, "FAILBANNOTIFIERPOLL", "%d", i);

			char *result = NULL;

			// WebIf allows modifying many things. Thus, all pages except images/css/static are expected to be non-threadsafe!
			if(pgidx != WEBIF_PAGE_IMAGE && pgidx != WEBIF_PAGE_FAVICON && pgidx != WEBIF_PAGE_GRAPH && pgidx != WEBIF_PAGE_ROBOTS) { cs_writelock(__func__, &http_lock); }
			switch(pgidx)
			{
			case WEBIF_PAGE_CONFIG:
				tpl_addVar(vars, TPLADD, "CONFIG_CONTENT", send_ncam_config(vars, &params));
				result = tpl_getTpl(vars, "CONFIGCONTENT");
				break;
			case WEBIF_PAGE_READERS:
				result = send_ncam_reader(vars, &params, 0);
				break;
			case WEBIF_PAGE_ENTITLEMENTS:
				result = send_ncam_entitlement(vars, &params, 0);
				break;
			case WEBIF_PAGE_STATUS:
				result = send_ncam_status(vars, &params, 0);
				break;
			case WEBIF_PAGE_USERCONFIG:
				result = send_ncam_user_config(vars, &params, 0);
				break;
			case WEBIF_PAGE_READERCONFIG:
				result = send_ncam_reader_config(vars, &params);
				break;
			case WEBIF_PAGE_SERVICES:
				result = send_ncam_services(vars, &params);
				break;
			case WEBIF_PAGE_USER_EDIT:
				result = send_ncam_user_config_edit(vars, &params, 0);
				break;
			case WEBIF_PAGE_SERVICES_EDIT:
				result = send_ncam_services_edit(vars, &params);
				break;
			case WEBIF_PAGE_SAVETEMPLATES:
				result = send_ncam_savetpls(vars, f, extraheader);
				break;
			case WEBIF_PAGE_SHUTDOWN:
				result = send_ncam_shutdown(vars, f, &params, 0, keepalive, extraheader);
				break;
			case WEBIF_PAGE_SCRIPT:
				result = send_ncam_script(vars, &params);
				break;
			case WEBIF_PAGE_SCANUSB:
				result = send_ncam_scanusb(vars);
				break;
			case WEBIF_PAGE_FILES:
				result = send_ncam_files(vars, &params, 0);
				break;
			case WEBIF_PAGE_READERSTATS:
				result = send_ncam_reader_stats(vars, &params, 0);
				break;
			case WEBIF_PAGE_FAILBAN:
				result = send_ncam_failban(vars, &params, 0);
				break;
			case WEBIF_PAGE_API_HTML:
				result = send_ncam_api(vars, f, &params, keepalive, 1, extraheader);
				break; //ncamapi.html
			case WEBIF_PAGE_IMAGE:
				result = send_ncam_image(vars, f, &params, NULL, modifiedheader, etagheader, extraheader);
				break;
			case WEBIF_PAGE_FAVICON:
				result = send_ncam_image(vars, f, &params, "ICMAI", modifiedheader, etagheader, extraheader);
				break;
			case WEBIF_PAGE_GRAPH:
				result = send_ncam_graph(vars);
				break;
			case WEBIF_PAGE_API_XML:
				result = send_ncam_api(vars, f, &params, keepalive, 1, extraheader);
				break; //ncamapi.xml
#ifdef CS_CACHEEX
			case WEBIF_PAGE_CACHEEX:
				result = send_ncam_cacheex(vars, &params, 0);
				break;
#endif
			case WEBIF_PAGE_API_JSON:
				result = send_ncam_api(vars, f, &params, keepalive, 2, extraheader);
				break; //ncamapi.json
			case WEBIF_PAGE_EMM:
				result = send_ncam_EMM(vars, &params);
				break; //emm.html
			case WEBIF_PAGE_EMM_RUNNING:
				result = send_ncam_EMM_running(vars, &params);
				break; //emm_running.html
			case WEBIF_PAGE_ROBOTS:
				result = send_ncam_robots_txt(f);
				break; //robots.txt
#ifdef MODULE_GHTTP
			case WEBIF_PAGE_GHTTP:
				result = send_ncam_ghttp(vars, &params, 0);
				break;
#endif
#ifdef WEBIF_LIVELOG
			case WEBIF_PAGE_LOGPOLL:
				result = send_ncam_logpoll(vars, &params);
				break;
#endif
			default:
				result = send_ncam_status(vars, &params, 0);
				break;
			}
			if(pgidx != WEBIF_PAGE_IMAGE && pgidx != WEBIF_PAGE_FAVICON && pgidx != WEBIF_PAGE_GRAPH && pgidx != WEBIF_PAGE_ROBOTS) { cs_writeunlock(__func__, &http_lock); }

			if(result == NULL || !strcmp(result, "0") || cs_strlen(result) == 0) { send_error500(f); }
			else if(strcmp(result, "1"))
			{
				//it doesn't make sense to check for modified etagheader here as standard template has timestamp in output and so site changes on every request
				if(pgidx == WEBIF_PAGE_API_HTML || pgidx == WEBIF_PAGE_API_XML)
					{ send_headers(f, 200, "OK", extraheader, "text/xml", 0, cs_strlen(result), NULL, 0); }
				else if(pgidx == WEBIF_PAGE_GRAPH)
					{ send_headers(f, 200, "OK", extraheader, "image/svg+xml", 0, cs_strlen(result), NULL, 0); }
				else if(pgidx == WEBIF_PAGE_API_JSON)
					{ send_headers(f, 200, "OK", extraheader, "text/javascript", 0, cs_strlen(result), NULL, 0); }
				else
					{ send_headers(f, 200, "OK", extraheader, "text/html", 0, cs_strlen(result), NULL, 0); }
				webif_write(result, f);
			}
			tpl_clear(vars);
		}
		NULLFREE(filebuf);
	}
	while(*keepalive == 1 && !exit_oscam);
	return 0;
}

#ifdef WITH_SSL
/* Extract and validate a Host header value (hostname/IPv4/bracketed IPv6 + optional :port). */
static bool webif_extract_valid_host(const char *req, char *out, size_t out_size)
{
	if(!req || !out || out_size < 2) { return false; }
	const char *line = strstr(req, "\r\n");
	if(!line) { return false; }
	line += 2;

	while(*line && !(line[0] == '\r' && line[1] == '\n'))
	{
		const char *line_end = strstr(line, "\r\n");
		if(!line_end) { break; }
		if((size_t)(line_end - line) >= 5 && strncasecmp(line, "Host:", 5) == 0)
		{
			const char *p = line + 5;
			const char *end = line_end;
			while(p < end && (*p == ' ' || *p == '\t')) { p++; }
			while(end > p && (end[-1] == ' ' || end[-1] == '\t')) { end--; }
			size_t len = (size_t)(end - p);
			if(len == 0 || len >= out_size) { return false; }

			const char *scan = p;
			if(*scan == '[')
			{
				scan++;
				const char *v6_start = scan;
				while(scan < end && *scan != ']')
				{
					unsigned char c = (unsigned char)*scan;
					if(!(isxdigit(c) || c == ':' || c == '.')) { return false; }
					scan++;
				}
				if(scan == v6_start || scan >= end || *scan != ']') { return false; }
				scan++;
			}
			else
			{
				const char *host_start = scan;
				while(scan < end && *scan != ':')
				{
					unsigned char c = (unsigned char)*scan;
					if(!(isalnum(c) || c == '.' || c == '-')) { return false; }
					scan++;
				}
				if(scan == host_start) { return false; }
			}

			if(scan < end)
			{
				if(*scan != ':') { return false; }
				scan++;
				if(scan >= end) { return false; }
				while(scan < end)
				{
					if(!isdigit((unsigned char)*scan)) { return false; }
					scan++;
				}
			}

			memcpy(out, p, len);
			out[len] = '\0';
			return true;
		}
		line = line_end + 2;
	}
	return false;
}
#endif

static void *serve_process(void *conn)
{
	struct s_connection *myconn = (struct s_connection *)conn;
	int32_t s = myconn->socket;
	struct s_client *cl = myconn->cl;
	IN_ADDR_T in;
	IP_ASSIGN(in, myconn->remote);

	set_thread_name(__func__);

#ifdef WITH_SSL
	SSL *ssl = myconn->ssl;
	SAFE_SETSPECIFIC(getssl, ssl);
#endif
	NULLFREE(myconn);

	SAFE_SETSPECIFIC(getip, &in);
	SAFE_SETSPECIFIC(getclient, cl);

	int8_t keepalive = 0;
	SAFE_SETSPECIFIC(getkeepalive, &keepalive);

#ifdef WITH_SSL
	if(ssl_active)
	{
		FILE *f = NULL;
		int32_t request_ok = -1;
		if(SSL_set_fd(ssl, s))
		{
			int32_t ok = webif_ssl_accept(ssl, s);
			if(ok == 1)
			{
				request_ok = process_request((FILE *)ssl, in);

			}
			else if(ok == 0)
			{
				f = fdopen(s, "r+");
				if(f != NULL)
				{
					char *filebuf = NULL;
					char host[256];
					int32_t bufsize = readRequest(f, in, &filebuf, 1);

					if(filebuf && bufsize > 0 && webif_extract_valid_host(filebuf, host, sizeof(host)))
					{
						char extra[280];
						snprintf(extra, sizeof(extra), "Location: https://%s", host);
						send_error(f, 301, "Moved Permanently", extra, "This web server is running in SSL mode.", 1);
					}
					else
						{ send_error(f, 400, "Bad Request", NULL, "This web server is running in SSL mode.", 1); }
					fflush(f);
					NULLFREE(filebuf);
				}
				else
				{
					cs_log_dbg(D_TRACE, "WebIf: fdopen(%d) failed. (errno=%d %s)", s, errno, strerror(errno));
				}
			}
		}
		else { cs_log("WebIf: Error calling SSL_set_fd()."); }
		if(request_ok >= 0) { SSL_shutdown(ssl); }
		SSL_free(ssl);
		/* A fallback stream owns the socket; release TLS before its descriptor. */
		if(f != NULL) { fclose(f); }
		else { close(s); }
	}
	else
#endif
	{
		FILE *f;
		f = fdopen(s, "r+");
		if(f != NULL)
		{
			process_request(f, in);
			fflush(f);
			shutdown(s, SHUT_WR);
			fclose(f);
		}
		else
		{
			cs_log_dbg(D_TRACE, "WebIf: fdopen(%d) failed. (errno=%d %s)", s, errno, strerror(errno));
			shutdown(s, SHUT_WR);
			close(s);
		}
	}

	webif_worker_release();
	return NULL;
}

static void *http_server(void *UNUSED(d))
{
	struct s_client *cl = create_client(first_client->ip);
	if(cl == NULL) { return NULL; }
	SAFE_SETSPECIFIC(getclient, cl);
	cl->typ = 'h';
	int32_t s, reuse = 1;
	struct s_connection *conn;

	set_thread_name(__func__);

	/* Create cryptographically strong random key for nonce value generation */
	webif_random_hex(noncekey, 16);

	/* Prepare base64 decoding array */
	b64prepare();
	webif_tpls_prepare();

	tpl_checkDiskRevisions();

	cs_lock_create(__func__, &http_lock, "http_lock", 10000);
	init_noncelocks();

	memset(&p_stat_cur, 0x0, sizeof(p_stat_cur));

	if(pthread_key_create(&getip, NULL))
	{
		cs_log("Could not create getip");
		return NULL;
	}
	if(pthread_key_create(&getkeepalive, NULL))
	{
		cs_log("Could not create getkeepalive");
		return NULL;
	}

	struct SOCKADDR sin;
	socklen_t len = 0;
	memset(&sin, 0, sizeof(sin));

	bool do_ipv6 = config_enabled(IPV6SUPPORT);
#ifdef IPV6SUPPORT
	if(do_ipv6)
	{
		if(IP_ISSET(cfg.http_srvip) && (IN6_IS_ADDR_V4MAPPED(&cfg.http_srvip) || IN6_IS_ADDR_V4COMPAT(&cfg.http_srvip)))
		{
			do_ipv6 = false;
		}
		else if(!IP_ISSET(cfg.http_srvip) && IP_ISSET(cfg.srvip) && (IN6_IS_ADDR_V4MAPPED(&cfg.srvip) || IN6_IS_ADDR_V4COMPAT(&cfg.srvip)))
		{
			do_ipv6 = false;
		}
	}
	if(do_ipv6)
	{
		len = sizeof(struct sockaddr_in6);
		if((sock = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP)) < 0)
		{
			cs_log("HTTP Server: ERROR: Creating IPv6 socket failed! (errno=%d %s)", errno, strerror(errno));
			cs_log("HTTP Server: Falling back to IPv4.");
			do_ipv6 = false;
		}
		else
		{
			struct sockaddr_in6 *ia = (struct sockaddr_in6 *)&sin;

			if (IP_ISSET(cfg.http_srvip))
			{
				IP_ASSIGN(SIN_GET_ADDR(sin), cfg.http_srvip);
			}
			else if (IP_ISSET(cfg.srvip))
			{
				IP_ASSIGN(SIN_GET_ADDR(sin), cfg.srvip);
			}
			else
			{
				ia->sin6_addr = in6addr_any;
			}

			ia->sin6_family = AF_INET6;
			ia->sin6_port = htons(cfg.http_port);
		}
	}
#endif
	if(!do_ipv6)
	{
		len = sizeof(struct sockaddr_in);
		if((sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)) < 0)
		{
			cs_log("HTTP Server: ERROR: Creating socket failed! (errno=%d %s)", errno, strerror(errno));
			return NULL;
		}
		struct sockaddr_in *ia4 = (struct sockaddr_in *)&sin;
		ia4->sin_family = AF_INET;
#ifdef IPV6SUPPORT
		if(IP_ISSET(cfg.http_srvip))
			{ ia4->sin_addr.s_addr = cfg.http_srvip.s6_addr32[3]; }
		else if(IP_ISSET(cfg.srvip))
			{ ia4->sin_addr.s_addr = cfg.srvip.s6_addr32[3]; }
#else
		if(IP_ISSET(cfg.http_srvip))
			{ ia4->sin_addr.s_addr = cfg.http_srvip; }
		else if(IP_ISSET(cfg.srvip))
			{ ia4->sin_addr.s_addr = cfg.srvip; }
#endif
		// The default is INADDR_ANY (0)
		ia4->sin_port = htons(cfg.http_port);
	}

	if(setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0)
	{
		cs_log("HTTP Server: Setting SO_REUSEADDR via setsockopt failed! (errno=%d %s)", errno, strerror(errno));
	}

	if(bind(sock, (struct sockaddr *)&sin, len) < 0)
	{
		cs_log("HTTP Server couldn't bind on port %d (errno=%d %s). Not starting HTTP!", cfg.http_port, errno, strerror(errno));
		close(sock);
		return NULL;
	}

	if(listen(sock, SOMAXCONN) < 0)
	{
		cs_log("HTTP Server: Call to listen() failed! (errno=%d %s)", errno, strerror(errno));
		close(sock);
		return NULL;
	}

	IN_ADDR_T bound_ip;
	set_null_ip(&bound_ip);
#ifdef IPV6SUPPORT
	if(do_ipv6)
		{ IP_ASSIGN(bound_ip, ((struct sockaddr_in6 *)&sin)->sin6_addr); }
	else
		{ cs_in6addr_ipv4map(&bound_ip, ((struct sockaddr_in *)&sin)->sin_addr.s_addr); }
#else
	bound_ip = ((struct sockaddr_in *)&sin)->sin_addr.s_addr;
#endif

#ifdef WITH_SSL
	if(pthread_key_create(&getssl, NULL))
	{
		cs_log("Could not create getssl");
	}

	SSL_CTX *ctx = NULL;
	if(cfg.http_use_ssl)
	{
		ctx = SSL_Webif_Init();
		if(ctx == NULL)
			{ cs_log("SSL could not be initialized. Starting WebIf in plain mode."); }
		else { ssl_active = 1; }
	}
	else { ssl_active = 0; }
	cs_log("HTTP%s Server running. ip=%s port=%d (%s)", ssl_active ? "S" : "", cs_inet_ntoa(bound_ip), cfg.http_port, ssl_active ? OPENSSL_VERSION_TEXT : "no SSL");
#else
	cs_log("HTTP Server running. ip=%s port=%d", cs_inet_ntoa(bound_ip), cfg.http_port);
#endif

	struct SOCKADDR remote;
	memset(&remote, 0, sizeof(remote));

	while(!exit_oscam)
	{
		if((s = accept(sock, (struct sockaddr *) &remote, &len)) < 0)
		{
			if(exit_oscam)
				{ break; }
			if(errno != EAGAIN && errno != EINTR)
			{
				cs_log("HTTP Server: Error calling accept() (errno=%d %s)", errno, strerror(errno));
				cs_sleepms(100);
			}
			else { cs_sleepms(5); }
			continue;
		}
		else
		{
			if(!webif_worker_acquire())
			{
				cs_log_dbg(D_TRACE, "WebIf: Max concurrent workers (%d) reached, closing connection.", WEBIF_MAX_WORKERS);
				close(s);
				cs_sleepms(5);
				continue;
			}
			getpeername(s, (struct sockaddr *) &remote, &len);
			if(!cs_malloc(&conn, sizeof(struct s_connection)))
			{
				close(s);
				webif_worker_release();
				continue;
			}
			setTCPTimeouts(s);
			setWebifTCPTimeouts(s);

			cur_client()->last = time((time_t *)0); //reset last busy time
			conn->cl = cur_client();
#ifdef IPV6SUPPORT
			if(do_ipv6)
			{
				struct sockaddr_in6 *ra = (struct sockaddr_in6 *)&remote;
				memcpy(&conn->remote, &ra->sin6_addr, sizeof(struct in6_addr));
			}
			else
			{
				struct sockaddr_in *fba = (struct sockaddr_in *)&remote;
				cs_in6addr_ipv4map(&conn->remote, fba->sin_addr.s_addr);
			}
#else
			memcpy(&conn->remote, &remote.sin_addr, sizeof(struct in_addr));
#endif
			conn->socket = s;
#ifdef WITH_SSL
			conn->ssl = NULL;
			if(ssl_active)
			{
				conn->ssl = SSL_new(ctx);
				if(conn->ssl == NULL)
				{
					cs_log("WebIf: Error calling SSL_new().");
					close(s);
					NULLFREE(conn);
					webif_worker_release();
					continue;
				}
			}
#endif

			int32_t ret = start_thread("webif workthread", serve_process, (void *)conn, NULL, 1, 1);
			if(ret)
			{
#ifdef WITH_SSL
				if(conn->ssl) { SSL_free(conn->ssl); }
#endif
				close(s);
				NULLFREE(conn);
				webif_worker_release();
			}
		}
	}
	// Wait a bit so that we don't close ressources while http threads are active
	cs_sleepms(300);
#ifdef WITH_SSL
	SSL_CTX_free(ctx);
	CRYPTO_set_dynlock_create_callback(NULL);
	CRYPTO_set_dynlock_lock_callback(NULL);
	CRYPTO_set_dynlock_destroy_callback(NULL);
	CRYPTO_set_locking_callback(NULL);
	CRYPTO_set_id_callback(NULL);
	OPENSSL_free(lock_cs);
	lock_cs = NULL;
#endif
	cs_log("HTTP Server stopped");
	free_client(cl);
	close(sock);
	return NULL;
}

void webif_client_reset_lastresponsetime(struct s_client * cl)
{
	int32_t i;
	for(i = 0; i < CS_ECM_RINGBUFFER_MAX; i++)
	{
		cl->cwlastresptimes[i].duration = 0;
		cl->cwlastresptimes[i].timestamp = time((time_t *)0);
		cl->cwlastresptimes[i].rc = 0;
	}
	cl->cwlastresptimes_last = 0;
}

void webif_client_add_lastresponsetime(struct s_client * cl, int32_t ltime, time_t timestamp, int32_t rc)
{
	int32_t last = cl->cwlastresptimes_last = (cl->cwlastresptimes_last + 1) & (CS_ECM_RINGBUFFER_MAX - 1);
	cl->cwlastresptimes[last].duration = ltime > 9999 ? 9999 : ltime;
	cl->cwlastresptimes[last].timestamp = timestamp;
	cl->cwlastresptimes[last].rc = rc;
}

void webif_client_init_lastreader(struct s_client * client, ECM_REQUEST * er, struct s_reader * er_reader, const char *stxt[])
{
#ifdef CS_CACHEEX_AIO
	if(er->rc == E_CACHEEX && cfg.cacheex_srcname_webif)
	{
		if(er->cacheex_src && !er->cacheex_src->kill)
			{ cs_strncpy(client->lastreader, username(er->cacheex_src), sizeof(client->lastreader)); }
		else if(er_reader)
			{ cs_strncpy(client->lastreader, username(er_reader->client), sizeof(client->lastreader)); }
		else
			{ cs_strncpy(client->lastreader, stxt[er->rc], sizeof(client->lastreader)); }
		return;
	}
#endif
	if(er_reader)
	{
		if(er->rc == E_FOUND)
			{ cs_strncpy(client->lastreader, er_reader->label, sizeof(client->lastreader)); }
		else if(er->rc == E_CACHEEX)
			{ cs_strncpy(client->lastreader, "cache3", sizeof(client->lastreader)); }
		else if(er->rc < E_NOTFOUND)
			{ snprintf(client->lastreader, sizeof(client->lastreader) - 1, "%.54s (cache)", er_reader->label); }
		else
			{ cs_strncpy(client->lastreader, stxt[er->rc], sizeof(client->lastreader)); }
	}
	else
	{
		cs_strncpy(client->lastreader, stxt[er->rc], sizeof(client->lastreader));
	}
}

void webif_init(void)
{
	char buf[8], fname[256];
	snprintf(buf, 8, "%'d", 7);
	if(strcmp(buf, "7"))
	{
		useLocal = 0;
	}

	if(cfg.http_port == 0)
	{
		cs_log("http disabled");
		return;
	}

	if(cs_http_use_utf8)
	{
		cfg.http_utf8 = 1;
	}

	if((cfg.http_user != NULL) != (cfg.http_pwd != NULL))
	{
		cs_log("HTTP Server: ERROR: incomplete HTTP credentials (both httpuser and httppwd must be set). Not starting HTTP!");
		return;
	}

	get_config_filename(fname, sizeof(fname), "ncam.srvid2");
	use_srvid2 = file_exists(fname);

	if(start_thread("http", http_server, NULL, &httpthread, 0, 1) == 0)
	{
		httpthread_running = 1;
	}
}

void webif_close(void)
{
	if(!sock)
		{ return; }

	shutdown(sock, 2);
	close(sock);

	if(httpthread_running)
		{ SAFE_THREAD_JOIN(httpthread, NULL); }
}

#endif
