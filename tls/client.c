// One engine, owned exclusively by the WAN executor. No libc, OS I/O or clock.
#include <bearssl.h>
#include <string.h>

size_t strlen(const char *s){size_t n=0;while(s[n])n++;return n;}
int strcmp(const char *a,const char *b){
    while(*a && *a==*b){a++;b++;}
    return (unsigned char)*a-(unsigned char)*b;
}
char *strchr(const char *s,int ch){
    for(;;s++){if(*s==(char)ch)return (char*)s;if(!*s)return NULL;}
}

#define ROOTS 256
static br_x509_trust_anchor anchors[ROOTS];
static br_x509_decoder_context decoder;
static unsigned char names[ROOTS][1024], keys[ROOTS][1056];
static size_t count, dnlen;
static br_ssl_client_context client;
static br_x509_minimal_context verifier;
static unsigned char buffer[BR_SSL_BUFSIZE_BIDI];
static br_ssl_engine_context *const eng=&client.eng;
static char server[254];

static void dn(void *ctx,const void *buf,size_t len){
    (void)ctx;
    if(dnlen>1024 || len>1024-dnlen){dnlen=1025;return;}
    memcpy(names[count]+dnlen,buf,len);
    dnlen+=len;
}
void dt_root(const unsigned char *der,size_t len){
    if(count>=ROOTS)return;
    dnlen=0;
    br_x509_decoder_init(&decoder,dn,NULL);
    br_x509_decoder_push(&decoder,der,len);
    const br_x509_pkey *key=br_x509_decoder_get_pkey(&decoder);
    if(!key || !br_x509_decoder_isCA(&decoder) || !dnlen || dnlen>1024)return;
    br_x509_trust_anchor *a=&anchors[count];
    a->dn.data=names[count];a->dn.len=dnlen;
    a->flags=BR_X509_TA_CA;
    a->pkey=*key;
    unsigned char *dst=keys[count];
    if(key->key_type==BR_KEYTYPE_RSA){
        br_rsa_public_key *pk=&a->pkey.key.rsa;
        if(pk->nlen<256 || pk->nlen>1024 || pk->elen>32)return;
        memcpy(dst,pk->n,pk->nlen);pk->n=dst;dst+=pk->nlen;
        memcpy(dst,pk->e,pk->elen);pk->e=dst;
    }else if(key->key_type==BR_KEYTYPE_EC){
        br_ec_public_key *pk=&a->pkey.key.ec;
        if(pk->qlen>1056)return;
        memcpy(dst,pk->q,pk->qlen);pk->q=dst;
    }else return;
    count++;
}

int dt_start(const char *host,size_t n,const void *seed,unsigned days,unsigned seconds){
    static const uint16_t suites[]={
        BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        BR_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    };
    if(!count || !n || n>=sizeof server)return 0;
    memcpy(server,host,n);server[n]=0;
    br_ssl_client_init_full(&client,&verifier,anchors,count);
    br_x509_minimal_set_time(&verifier,days,seconds);
    br_x509_minimal_set_minrsa(&verifier,256);
    br_ssl_engine_set_versions(eng,BR_TLS12,BR_TLS12);
    br_ssl_engine_set_suites(eng,suites,sizeof suites/sizeof suites[0]);
    br_ssl_engine_set_buffer(eng,buffer,sizeof buffer,1);
    br_ssl_engine_inject_entropy(eng,seed,32);
    return br_ssl_client_reset(&client,server,0);
}
unsigned dt_state(void){return br_ssl_engine_current_state(eng);}
int dt_error(void){return br_ssl_engine_last_error(eng);}
unsigned char *dt_buf(unsigned op,size_t *len){
    switch(op){
        case BR_SSL_SENDREC:return br_ssl_engine_sendrec_buf(eng,len);
        case BR_SSL_RECVREC:return br_ssl_engine_recvrec_buf(eng,len);
        case BR_SSL_SENDAPP:return br_ssl_engine_sendapp_buf(eng,len);
        default:return br_ssl_engine_recvapp_buf(eng,len);
    }
}
void dt_ack(unsigned op,size_t len){
    switch(op){
        case BR_SSL_SENDREC:br_ssl_engine_sendrec_ack(eng,len);break;
        case BR_SSL_RECVREC:br_ssl_engine_recvrec_ack(eng,len);break;
        case BR_SSL_SENDAPP:br_ssl_engine_sendapp_ack(eng,len);br_ssl_engine_flush(eng,0);break;
        case BR_SSL_RECVAPP:br_ssl_engine_recvapp_ack(eng,len);break;
    }
}
static void wipe(void *p,size_t n){
    volatile unsigned char *q=p;while(n--)*q++=0;
}
void dt_reset(void){
    wipe(&client,sizeof client);wipe(&verifier,sizeof verifier);
    wipe(buffer,sizeof buffer);wipe(server,sizeof server);
}
