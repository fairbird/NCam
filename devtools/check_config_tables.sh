#!/bin/sh

set -- ncam-config-global.c ncam-config-account.c ncam-config-reader.c

echo "** Checking config tables stored in: $*"

if [ ! -f globals.h ]
then
	echo "ERROR: Run this script in the ncam source directory (where globals.h file is)."
	exit 1
fi

check_int() {
	DEF=$1
	TYPE=$2
	shift 2
	echo "== Checking $DEF -> config parser expects '$TYPE' type but globals.h is THE CORRECT ONE"
	cat "$@" | grep "$DEF" | grep -w OFS | tr -d ' \t' | cut -d\( -f3 | cut -d\) -f1 | while IFS= read -r VAR
	do
		[ "$VAR" = "cacheex.maxhop" ] && continue
		awk '{print $1 " " $2 }' globals.h | grep -vE "^[#/]" | sed -e 's|;||g' | grep -w "$VAR" | while IFS= read -r Z
		do
			if [ "$TYPE $VAR" != "$Z" ]
			then
				printf 'globals.h: %-32s | config: %s %s\n' "$Z" "$TYPE" "$VAR"
			fi
		done
	done
}

check_int DEF_OPT_INT8   int8_t   "$@"
check_int DEF_OPT_UINT8  uint8_t  "$@"
check_int DEF_OPT_INT32  int32_t  "$@"
check_int DEF_OPT_UINT32 uint32_t "$@"

echo "== Checking DEF_OPT_STR (strings) -> config parser expects 'char *' type"
cat "$@" | grep DEF_OPT_STR | grep OFS | awk '{print $3}' | sed "s|OFS(||;s|)||;s|,||" | while IFS= read -r VAR
do
	grep -w "$VAR" globals.h | grep -vwE "(\*$VAR|#include)" | grep -w --color "$VAR"
done

echo "== Checking DEF_OPT_SSTR (static strings) -> config parser expects 'char[x]'"
cat "$@" | grep DEF_OPT_SSTR | grep OFS | awk '{print $3}' | sed "s|OFS(||;s|)||;s|,||" | while IFS= read -r VAR
do
	grep -w "$VAR" globals.h | grep -vE "(\[|#define)" | grep -w --color "$VAR"
done

echo "== Checking DEF_OPT_HEX (arrays) -> config parser expects 'uint8_t[x]' type"
cat "$@" | grep DEF_OPT_HEX | grep OFS | awk '{print $3}' | sed "s|OFS(||;s|)||;s|,||" | while IFS= read -r VAR
do
	grep -w "$VAR" globals.h | grep -vw uint8_t | grep -w --color "$VAR"
done
