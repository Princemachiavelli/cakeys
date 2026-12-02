/*
 * SoftHSM: C_SignInit with a P-256 private key and every signing mechanism the token lists.
 *
 *   sign_mismatch <libsofthsm2.so> <token label> <user pin> gen
 *       generate the P-256 key pair (label "ec") on the token
 *   sign_mismatch <libsofthsm2.so> <token label> <user pin> list
 *       print every mechanism with CKF_SIGN, one hex number per line
 *   sign_mismatch <libsofthsm2.so> <token label> <user pin> one <mechanism>
 *       C_SignInit(mechanism, EC private key) and, if it returns CKR_OK, C_Sign on 32 bytes.
 *       Prints "init=0x.. sign=0x.. len=N"; a crash shows as the process's signal.
 *
 * The driver (repro.sh) runs "one" in a fresh process per mechanism, so each case has its own
 * C_Initialize and a crash ends only that case.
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

static CK_FUNCTION_LIST_PTR f;

static void die(const char *what, CK_RV rv) {
	fprintf(stderr, "%s: 0x%lx\n", what, (unsigned long)rv);
	exit(2);
}

static CK_SLOT_ID find_slot(const char *label) {
	CK_SLOT_ID slots[64];
	CK_ULONG n = 64;
	CK_RV rv = f->C_GetSlotList(CK_TRUE, slots, &n);
	if (rv) die("C_GetSlotList", rv);
	for (CK_ULONG i = 0; i < n; i++) {
		CK_TOKEN_INFO ti;
		if (f->C_GetTokenInfo(slots[i], &ti)) continue;
		size_t l = strlen(label);
		if (memcmp(ti.label, label, l) == 0 && (l == 32 || ti.label[l] == ' ')) return slots[i];
	}
	fprintf(stderr, "no token %s\n", label);
	exit(2);
}

int main(int argc, char **argv) {
	if (argc < 5) {
		fprintf(stderr, "usage: %s module label pin gen|list|one [mech]\n", argv[0]);
		return 2;
	}
	void *h = dlopen(argv[1], RTLD_NOW);
	if (!h) { fprintf(stderr, "%s\n", dlerror()); return 2; }
	CK_C_GetFunctionList gfl = (CK_C_GetFunctionList)dlsym(h, "C_GetFunctionList");
	CK_RV rv = gfl(&f);
	if (rv) die("C_GetFunctionList", rv);
	if ((rv = f->C_Initialize(NULL))) die("C_Initialize", rv);
	CK_SLOT_ID slot = find_slot(argv[2]);

	if (strcmp(argv[4], "list") == 0) {
		CK_MECHANISM_TYPE m[512];
		CK_ULONG n = 512;
		if ((rv = f->C_GetMechanismList(slot, m, &n))) die("C_GetMechanismList", rv);
		for (CK_ULONG i = 0; i < n; i++) {
			CK_MECHANISM_INFO mi;
			if (f->C_GetMechanismInfo(slot, m[i], &mi) == CKR_OK && (mi.flags & CKF_SIGN))
				printf("0x%lx\n", (unsigned long)m[i]);
		}
		return 0;
	}

	CK_SESSION_HANDLE s;
	if ((rv = f->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &s)))
		die("C_OpenSession", rv);
	if ((rv = f->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR)argv[3], strlen(argv[3]))))
		die("C_Login", rv);

	CK_BBOOL yes = CK_TRUE;
	char label[] = "ec";

	if (strcmp(argv[4], "gen") == 0) {
		/* OID 1.2.840.10045.3.1.7, prime256v1 */
		CK_BYTE p256[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
		CK_ATTRIBUTE pub[] = {
			{CKA_TOKEN, &yes, sizeof yes},
			{CKA_VERIFY, &yes, sizeof yes},
			{CKA_EC_PARAMS, p256, sizeof p256},
			{CKA_LABEL, label, 2},
		};
		CK_ATTRIBUTE priv[] = {
			{CKA_TOKEN, &yes, sizeof yes},
			{CKA_PRIVATE, &yes, sizeof yes},
			{CKA_SIGN, &yes, sizeof yes},
			{CKA_LABEL, label, 2},
		};
		CK_MECHANISM gen = {CKM_EC_KEY_PAIR_GEN, NULL, 0};
		CK_OBJECT_HANDLE hpub, hpriv;
		if ((rv = f->C_GenerateKeyPair(s, &gen, pub, 4, priv, 4, &hpub, &hpriv)))
			die("C_GenerateKeyPair", rv);
		printf("generated P-256 key pair\n");
		return 0;
	}

	CK_MECHANISM_TYPE mech = strtoul(argv[5], NULL, 0);
	CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
	CK_ATTRIBUTE find[] = {{CKA_CLASS, &cls, sizeof cls}, {CKA_LABEL, label, 2}};
	CK_OBJECT_HANDLE key;
	CK_ULONG found = 0;
	f->C_FindObjectsInit(s, find, 2);
	f->C_FindObjects(s, &key, 1, &found);
	f->C_FindObjectsFinal(s);
	if (found != 1) { fprintf(stderr, "no EC key\n"); return 2; }

	/* Well-formed parameters for the mechanisms that need them, so a parameter check does not
	 * hide whether the key type is checked. */
	CK_RSA_PKCS_PSS_PARAMS pss = {CKM_SHA256, CKG_MGF1_SHA256, 32};
	CK_MECHANISM m = {mech, NULL, 0};
	switch (mech) {
	case CKM_RSA_PKCS_PSS:
	case CKM_SHA256_RSA_PKCS_PSS:
		pss = (CK_RSA_PKCS_PSS_PARAMS){CKM_SHA256, CKG_MGF1_SHA256, 32};
		m.pParameter = &pss; m.ulParameterLen = sizeof pss; break;
	case CKM_SHA1_RSA_PKCS_PSS:
		pss = (CK_RSA_PKCS_PSS_PARAMS){CKM_SHA_1, CKG_MGF1_SHA1, 20};
		m.pParameter = &pss; m.ulParameterLen = sizeof pss; break;
	case CKM_SHA224_RSA_PKCS_PSS:
		pss = (CK_RSA_PKCS_PSS_PARAMS){CKM_SHA224, CKG_MGF1_SHA224, 28};
		m.pParameter = &pss; m.ulParameterLen = sizeof pss; break;
	case CKM_SHA384_RSA_PKCS_PSS:
		pss = (CK_RSA_PKCS_PSS_PARAMS){CKM_SHA384, CKG_MGF1_SHA384, 48};
		m.pParameter = &pss; m.ulParameterLen = sizeof pss; break;
	case CKM_SHA512_RSA_PKCS_PSS:
		pss = (CK_RSA_PKCS_PSS_PARAMS){CKM_SHA512, CKG_MGF1_SHA512, 64};
		m.pParameter = &pss; m.ulParameterLen = sizeof pss; break;
	}

	CK_RV init = f->C_SignInit(s, &m, key);
	printf("init=0x%lx", (unsigned long)init);
	fflush(stdout);
	if (init == CKR_OK) {
		CK_BYTE data[32];
		memset(data, 0x5a, sizeof data);
		CK_BYTE sig[2048];
		CK_ULONG len = sizeof sig;
		CK_RV sr = f->C_Sign(s, data, sizeof data, sig, &len);
		printf(" sign=0x%lx len=%lu", (unsigned long)sr, (unsigned long)len);
	}
	printf("\n");
	f->C_Finalize(NULL);
	return 0;
}
