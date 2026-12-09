#ifndef NCAM_FAILBAN_H_
#define NCAM_FAILBAN_H_

extern void cs_failban_lock(void);
extern void cs_failban_unlock(void);
extern int32_t cs_failban_count(void);
extern int32_t cs_check_violation(IN_ADDR_T ip, int32_t port);
int32_t cs_add_violation_by_ip(IN_ADDR_T ip, int32_t port, char *info);
extern void cs_add_violation(struct s_client *cl, char *info);
extern void cs_add_violation_acosc(struct s_client *cl, char *info, int32_t acosc_penalty_duration);

#endif
