/* ML-KEM ACVP FIPS203-tr1 known-answer test (C11, Jansson).
 * Usage: test_tr1 [internalProjection.json | prompt.json expectedResults.json]
 * Build the library normally: USERSPACE, without ML_KEM_TEST.
 * The fixed entropy callback is for public test vectors ONLY.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <jansson.h>
#include "ml_kem.h"

#ifdef ML_KEM_TEST
#error "Build this test and the ML-KEM library without ML_KEM_TEST"
#endif

struct params {
    const char *name;
    enum ml_kem_k level;
    size_t ek, dk, ct;
};
static const struct params sets[] = {
    {"ML-KEM-512", ML_KEM_512, RES_PUBL_PART_LVL_512, LEN_SK_512, LEN_CIPHERTEXT_512},
    {"ML-KEM-768", ML_KEM_768, RES_PUBL_PART_LVL_768, LEN_SK_768, LEN_CIPHERTEXT_768},
    {"ML-KEM-1024", ML_KEM_1024, RES_PUBL_PART_LVL_1024, LEN_SK_1024, LEN_CIPHERTEXT_1024}
};
static const char *const operations[] = {
    "encapsulation", "decapsulation/expanded", "decapsulation/seed",
    "encapsulationKeyCheck", "decapsulationKeyCheck"
};
static u8 entropy_m[ML_KEM_SEED_BYTES];
static unsigned entropy_calls;
static int fixed_entropy(void *buf, size_t len)
{
    if(!buf || len != sizeof entropy_m || entropy_calls++) { return -1; }
    memcpy(buf, entropy_m, len);
    return 0;
}

static int nibble(unsigned char c)
{
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
    if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
    
    return -1;
}
static int read_hex(const json_t *v, u8 *out, size_t n)
{
    const char *s = json_string_value(v);
    if(!s || json_string_length(v) != 2 * n) { return -1; }
    for (size_t i = 0; i < n; ++i) 
    {
        int a = nibble((unsigned char)s[2*i]);
        int b = nibble((unsigned char)s[2*i+1]);
        if (a < 0 || b < 0) return -1;
        out[i] = (u8)((a << 4) | b);
    }
    
    return 0;
}
// Key-check vectors may deliberately have a nonstandard length
static u8 *read_key(const json_t *v, size_t *n)
{
    if(!json_is_string(v) || json_string_length(v) % 2) { return NULL; }
    *n = json_string_length(v) / 2;
    u8 *p = malloc(*n ? *n : 1);
    if(p && read_hex(v, p, *n)) { free(p); return NULL; }
    
    return p;
}
static const json_t *field(const json_t *t, const json_t *g, const char *name)
{
    const json_t *v = json_object_get(t, name);
    return v ? v : json_object_get(g, name);
}
static const char *strfield(const json_t *o, const char *name) { return json_string_value(json_object_get(o, name)); }

static int isstr(const json_t *o, const char *name, const char *value)
{
    const char *s = strfield(o, name);
    return s && !strcmp(s, value);
}

static int read_seed(const json_t *t, const json_t *g, u8 seed[64])
{
    const json_t *s = field(t, g, "seed");
    const json_t *d = field(t, g, "d"), *z = field(t, g, "z");
    /* Internal projections may carry unused optional properties. */
    if(json_is_null(s) || (json_is_string(s) && !json_string_length(s))) { s = NULL; }
    if(json_is_null(d) || (json_is_string(d) && !json_string_length(d))) { d = NULL; }
    if(json_is_null(z) || (json_is_string(z) && !json_string_length(z))) { z = NULL; }
    if(s && read_hex(s, seed, 64)) return -1;
    if(d || z) 
    {
        u8 dz[64];
        if (read_hex(d, dz, 32) || read_hex(z, dz + 32, 32)) return -1;
        if (s && memcmp(seed, dz, 64)) return -1;
        memcpy(seed, dz, 64);
    } else if(!s) { return -1; }
    return 0;
}

static const json_t *vector_set(const json_t *root)
{
    if(json_is_object(root)) { return root; }
    if(json_is_array(root)) 
    {
        const json_t *found = NULL;
        for(size_t i = 0; i < json_array_size(root); ++i) 
        {
            const json_t *v = json_array_get(root, i);
            if(json_is_array(json_object_get(v, "testGroups"))) 
            {
                if(found) { return NULL; }
                found = v;
            }
        }
        return found;
    }
    return NULL;
}

// Match IDs, not array offsets; duplicate IDs are rejected
static const json_t *by_id(const json_t *a, const char *key, const json_t *id)
{
    if(!json_is_integer(id) || !json_is_array(a)) { return NULL; }
    const json_t *found = NULL;
    for (size_t i = 0; i < json_array_size(a); ++i) 
    {
        const json_t *o = json_array_get(a, i), *v = json_object_get(o, key);
        if(json_is_integer(v) && json_integer_value(v) == json_integer_value(id)) 
        {
            if (found) { return NULL; }
            found = o;
        }
    }
    return found;
}

// NULL = pass; non-NULL = diagnostic. All comparisons are against NIST outputs
static const char *run_case(const struct params *p, int op, const json_t *g, const json_t *t, const json_t *e, struct ml_kem_pool_encaps_ctx *pool)
{
    u8 ek[RES_PUBL_PART_LVL_1024], dk[LEN_SK_1024];
    u8 c[LEN_CIPHERTEXT_1024], want_c[LEN_CIPHERTEXT_1024];
    u8 k[32], want_k[32], seed[64];
    struct ml_kem_general_keys_decaps_ctx *ctx;
    int ret;
    
    if(op == 0) 
    {
        if(read_hex(field(t,g,"ek"), ek,p->ek) ||
            read_hex(field(t,g,"m"), entropy_m,32) ||
				read_hex(json_object_get(e,"c"), want_c,p->ct) ||
					read_hex(json_object_get(e,"k"), want_k,32)) { return "invalid encapsulation JSON"; }
        // Both standalone and reusable-pool paths must match the KAT
        for(int mode = 0; mode < 2; ++mode) 
        {
            entropy_calls = 0;
            memset(c,0,sizeof c); memset(k,0,sizeof k);
            ret = ml_kem_encaps_core(mode ? pool : NULL, ek,p->ek,c,p->ct,k,32,fixed_entropy);
            if(ret || entropy_calls != 1) { return mode ? "pooled encapsulation/entropy failed" : "standalone encapsulation/entropy failed"; }
            if(memcmp(c,want_c,p->ct)) { return mode ? "pooled ciphertext mismatch" : "standalone ciphertext mismatch"; }
            if(memcmp(k,want_k,32)) { return mode ? "pooled shared secret mismatch" : "standalone shared secret mismatch"; }
        }
        return NULL;
    }
    
    if(op == 1 || op == 2) 
    {
        if(read_hex(field(t,g,"c"),c,p->ct) || read_hex(json_object_get(e,"k"),want_k,32)) { return "invalid decapsulation JSON"; }
        if(op == 1) 
        {
            if(read_hex(field(t,g,"dk"),dk,p->dk)) { return "invalid expanded dk"; }
            ctx = ml_kem_create_object_from_imported_sk(dk,p->dk,1);
        }else 
        {
            if(read_seed(t,g,seed)) { return "invalid seed (expected d || z)"; }
            ctx = ml_kem_create_object_from_imported_seeds(seed,64,p->level,1);
        }
        if(!ctx) { return "key import failed"; }
        
        // Repeat on the same context to exercise slot reuse and wiping
        const char *failure = NULL;
        for(int i=0; i<2; ++i) 
        {
            memset(k,0,sizeof k);
            ret = ml_kem_decaps_core(ctx,c,p->ct,k,32);
            if(ret) { failure = "decapsulation returned an error"; break; }
            if(memcmp(k,want_k,32)) { failure = "decapsulation shared secret mismatch"; break; }
        }
        ml_kem_destroy_core(ctx);
        return failure;
    }
    
    const json_t *expected = json_object_get(e,"testPassed");
    if(!json_is_boolean(expected)) { return "missing/invalid testPassed"; }
    int valid = json_is_true(expected);
    size_t n;
    u8 *key = read_key(field(t,g,op==3 ? "ek" : "dk"), &n);
    if(!key) { return "invalid key-check JSON or allocation failure"; }
    const char *failure = NULL;
    
    if(op == 3) 
    {
        // Do not prevalidate modulus here: test the actual public API
        memset(entropy_m,0,sizeof entropy_m);
        for (int mode=0; mode<2; ++mode) 
        {
            entropy_calls = 0;
            ret = ml_kem_encaps_core(mode ? pool : NULL,key,n,c,p->ct,k,32,fixed_entropy);
            if(valid ? (ret != 0 || entropy_calls != 1) : (ret != -ML_KEM_EINVAL)) 
            {
                if(failure) { failure = "standalone and pooled encapsulation key check mismatch"; }
                else { failure = mode ? "pooled encapsulation key check mismatch" : "standalone encapsulation key check mismatch"; }
            }
        }
    }else 
    {
        // The import API infers the parameter set from dk length. A length
        // Belonging to another set is invalid for the selected ACVP group
        if(n != p->dk && (n == LEN_SK_512 || n == LEN_SK_768 || n == LEN_SK_1024)) 
        {
            if(valid) { failure = "dk length does not match parameter set"; }
        }else
        {
            ctx = ml_kem_create_object_from_imported_sk(key,n,1);
            if((ctx != NULL) != valid) { failure = "decapsulation key check mismatch"; }
            if(ctx) { ml_kem_destroy_core(ctx); }
        }
    }
    free(key);
    return failure;
}

static json_t *load(const char *path)
{
    json_error_t error;
    json_t *j = json_load_file(path, JSON_REJECT_DUPLICATES, &error);
    if(!j) { fprintf(stderr,"%s:%d:%d: %s\n",path,error.line,error.column,error.text); }
    
    return j;
}

int main(int argc, char **argv)
{
    if(argc > 3) { fprintf(stderr,"Usage: %s [internalProjection.json | prompt.json expectedResults.json]\n",argv[0]); return 2; }
    
    json_t *input = load(argc >= 2 ? argv[1] : "vectors/internalProjection.json");
    json_t *output = argc == 3 ? load(argv[2]) : NULL;
    const json_t *vs = vector_set(input), *evs = argc == 3 ? vector_set(output) : vs;
    const json_t *groups = json_object_get(vs,"testGroups"), *egroups = json_object_get(evs,"testGroups");
    
    struct ml_kem_pool_encaps_ctx *pool = NULL;
    size_t passed[3][5] = {{0}}, failed[3][5] = {{0}};
    size_t total=0, bad=0;
    int status = 2;
    
    if(!vs || !evs || !isstr(vs,"algorithm","ML-KEM") || !isstr(vs,"mode","encapDecap") || !isstr(vs,"revision","FIPS203-tr1") || !json_is_array(groups) ||
			!json_is_array(egroups) || !json_array_size(groups) || json_array_size(groups) != json_array_size(egroups)) { fprintf(stderr,"Invalid vector set or group count\n"); goto done; }
	
    if(argc == 3 && (!json_is_integer(json_object_get(vs,"vsId")) || !json_is_integer(json_object_get(evs,"vsId")) ||
			json_integer_value(json_object_get(vs,"vsId")) != json_integer_value(json_object_get(evs,"vsId")))) { fprintf(stderr,"Vector set IDs differ\n"); goto done; }
			
    pool = create_encaps_pool(1,1,1);
    if(!pool) { fprintf(stderr,"Cannot create encapsulation pool\n"); goto done; }
    
    for(size_t i=0; i<json_array_size(groups); ++i) 
    {
        const json_t *g=json_array_get(groups,i), *gid=json_object_get(g,"tgId");
        const json_t *eg=by_id(egroups,"tgId",gid);
        const json_t *tests=json_object_get(g,"tests"), *etests=json_object_get(eg,"tests");
        
        int level=-1, op=-1;
        for(int j=0;j<3;++j) { if (isstr(g,"parameterSet",sets[j].name)) level=j; }
        
        if(isstr(g,"function","encapsulation")) { op=0; }
        else if(isstr(g,"function","decapsulation")) 
        {
            if(isstr(g,"keyFormat","expanded")) { op=1; }
            else if (isstr(g,"keyFormat","seed")) { op=2; }
        }else if(isstr(g,"function","encapsulationKeyCheck")) { op=3; }
        else if(isstr(g,"function","decapsulationKeyCheck")) { op=4; }
        
        if(level<0 || op<0 || !eg || by_id(groups,"tgId",gid)!=g || !json_is_array(tests) || !json_is_array(etests) || !json_array_size(tests) ||
            json_array_size(tests)!=json_array_size(etests)) { fprintf(stderr,"Unsupported/malformed group at index %zu\n",i); goto done; }
            
        for(size_t j=0;j<json_array_size(tests);++j) 
        {
            const json_t *t=json_array_get(tests,j), *tid=json_object_get(t,"tcId");
            const json_t *e=by_id(etests,"tcId",tid);
            if(!e || by_id(tests,"tcId",tid)!=t) { fprintf(stderr,"Missing or duplicate tcId\n"); goto done; }
            const char *why=run_case(&sets[level],op,g,t,e,pool);
            ++total;
            
            if(why) 
            {
                ++bad; ++failed[level][op];
                fprintf(stderr,"FAIL tgId=%lld tcId=%lld %s %s: %s\n",
                    (long long)json_integer_value(gid),(long long)json_integer_value(tid),sets[level].name,operations[op],why);
            }else { ++passed[level][op]; }
        }
    }
    
    printf("\n%-12s %-25s %8s %8s\n","Parameter","Operation","PASS","FAIL");
    for(int i=0;i<3;++i) { for (int j=0;j<5;++j) { printf("%-12s %-25s %8zu %8zu\n",sets[i].name,operations[j],passed[i][j],failed[i][j]); } }
    printf("\nTotal: %zu | Passed: %zu | Failed: %zu\n",total,total-bad,bad);
    
    status = bad ? 1 : 0;
    
    // This runner targets the full tr1 suite, not a filtered subset
    for (int i=0;i<3;++i) for (int j=0;j<5;++j) if (!passed[i][j] && !failed[i][j]) { fprintf(stderr,"Missing coverage: %s %s\n",sets[i].name,operations[j]); status=2; }
    
	done:
		if(pool) { ml_kem_encaps_pool_destroy(pool); }
		json_decref(output); json_decref(input);
		
		return status;
}
