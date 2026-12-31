// Three independent DevilTalk ring-3 console programs. No C runtime.
typedef unsigned long long word;
static word call(word id, void *data, word size) {
    __asm__ volatile("int $0x80" : "+a"(id) : "D"(data), "S"(size) : "memory", "cc");
    return id;
}
#define say(text) call(6, (text), sizeof(text)-1)
__attribute__((noreturn)) void _start(void) {
    char s[64];
#if defined(UPPER)
    say("Upper: enter text");
#elif defined(REVERSE)
    say("Reverse: enter text");
#else
    say("Count: enter text");
#endif
    word n = call(8, s, sizeof s);
    if (n > 0 && n <= sizeof s) {
#if defined(UPPER)
        for (word i=0;i<n;++i)
            if (s[i]>='a' && s[i]<='z') s[i]-=32;
#elif defined(REVERSE)
        for (word i=0;i<n/2;++i) {
            char c=s[i]; s[i]=s[n-i-1]; s[n-i-1]=c;
        }
#else
        word words=0;
        for (word i=0;i<n;++i)
            if (s[i]!=' ' && (!i || s[i-1]==' ')) ++words;
        char result[]="00 chars / 00 words";
        result[0]+=n/10; result[1]+=n%10;
        result[11]+=words/10; result[12]+=words%10;
        call(6,result,sizeof result-1);
        n=0;
#endif
        for (word i=0;i<n;i+=20) call(6,s+i,n-i<20?n-i:20);
    }
    call(7,0,0);
    for (;;) __asm__ volatile("pause");
}
