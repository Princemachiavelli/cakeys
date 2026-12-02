/*
 * A PKCS#11 module that forwards every call to another module, except that C_GetAttributeValue
 * treats the attribute types in $UNTOUCHED_TYPES as unknown in the way native-pkcs11 does:
 * it answers CKR_ATTRIBUTE_TYPE_INVALID and leaves those template entries exactly as the
 * caller passed them (no ulValueLen = CK_UNAVAILABLE_INFORMATION, as PKCS#11 v3.1 §5.7.5 case 2
 * requires). Every other entry is filled by the real module.
 *
 *   UNTOUCHED_MODULE=/path/to/libsofthsm2.so UNTOUCHED_TYPES=0x170,0x166 <client> libuntouched.so
 *
 * This stands in for p11-fault's planned `untouched = true` rule (cakeys docs/FAULT_SHIM.md,
 * "Still to add"), which p11-fault does not have yet.
 */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CK_PTR *
#define CK_DECLARE_FUNCTION(rv, name) rv name
#define CK_DECLARE_FUNCTION_POINTER(rv, name) rv(*name)
#define CK_CALLBACK_FUNCTION(rv, name) rv(*name)
#ifndef NULL_PTR
#define NULL_PTR 0
#endif
#include <p11-kit/pkcs11.h>

static CK_FUNCTION_LIST_PTR real;
static CK_FUNCTION_LIST table;
static CK_ATTRIBUTE_TYPE untouched[32];
static size_t n_untouched;

static int is_untouched(CK_ATTRIBUTE_TYPE t) {
	for (size_t i = 0; i < n_untouched; i++)
		if (untouched[i] == t) return 1;
	return 0;
}

static CK_RV get_attribute_value(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE o, CK_ATTRIBUTE_PTR t,
                                 CK_ULONG n) {
	CK_ATTRIBUTE *sub = calloc(n ? n : 1, sizeof *sub);
	CK_ULONG *where = calloc(n ? n : 1, sizeof *where);
	CK_ULONG m = 0, skipped = 0;
	if (!sub || !where) return CKR_HOST_MEMORY;
	for (CK_ULONG i = 0; i < n; i++) {
		if (is_untouched(t[i].type)) {
			skipped++;
			continue;
		}
		sub[m] = t[i];
		where[m++] = i;
	}
	CK_RV rv = m ? real->C_GetAttributeValue(s, o, sub, m) : CKR_OK;
	for (CK_ULONG j = 0; j < m; j++) t[where[j]].ulValueLen = sub[j].ulValueLen;
	free(sub);
	free(where);
	if (skipped && rv == CKR_OK) rv = CKR_ATTRIBUTE_TYPE_INVALID;
	return rv;
}

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR out) {
	if (!real) {
		const char *path = getenv("UNTOUCHED_MODULE");
		void *h = path ? dlopen(path, RTLD_NOW | RTLD_LOCAL) : NULL;
		if (!h) {
			fprintf(stderr, "untouched: cannot load UNTOUCHED_MODULE (%s)\n", path ? dlerror() : "unset");
			return CKR_GENERAL_ERROR;
		}
		CK_C_GetFunctionList gfl = (CK_C_GetFunctionList)dlsym(h, "C_GetFunctionList");
		CK_RV rv = gfl ? gfl(&real) : CKR_GENERAL_ERROR;
		if (rv != CKR_OK) return rv;
		const char *types = getenv("UNTOUCHED_TYPES");
		char *copy = strdup(types ? types : ""), *save = NULL;
		for (char *tok = strtok_r(copy, ",", &save); tok && n_untouched < 32;
		     tok = strtok_r(NULL, ",", &save))
			untouched[n_untouched++] = strtoul(tok, NULL, 0);
		free(copy);
		table = *real;
		table.version.major = 2;
		table.version.minor = 40;
		table.C_GetFunctionList = C_GetFunctionList;
		table.C_GetAttributeValue = get_attribute_value;
	}
	*out = &table;
	return CKR_OK;
}
