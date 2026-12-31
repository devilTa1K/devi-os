#pragma once
// DevilTalk graphical SDK v1. One freestanding translation unit per app.
typedef unsigned char byte;
typedef unsigned int rgb;
typedef unsigned long long word;
enum { KEY=1, DOWN, DRAG, UP, CLOSE };
enum { LEFT=0x2190, NORTH, RIGHT, SOUTH };
enum { BASE=0x091321, BAR=0x16263b, PANEL=0x253953, INK=0xeaf1ff,
       DIM=0x92a9c6, MINT=0x62eed3, GOLD=0xffcd75, RED=0xff907d };
typedef struct { int kind,key,x,y; } Event;
#ifdef SDK_TEST
static word invoke(word id,void *data,word op);
#else
static word invoke(word id,void *data,word op){
    __asm__ volatile("int $0x80" : "+a"(id) : "D"(data),"S"(op) : "memory","cc");
    return id;
}
#endif
static inline void quit(void){
    invoke(7,0,0);
    for (;;) __asm__ volatile("pause");
}
static inline Event next(void){
    word e=invoke(16,0,0);
    if ((byte)e>CLOSE) quit();
    return (Event){(byte)e,(int)(e>>8),(e>>8)&65535,(e>>24)&65535};
}
static inline int load(void *doc,int n){
    return n>0 && n<=8000 ? (int)invoke(16,doc,0x20000+n) : -1;
}
static inline int save(void *doc,int n){
    return n>0 && n<=8000 && invoke(16,doc,0x10000+n)==1;
}

static byte frame[12288];
static int used,overflow;
static inline void append(const void *data,int n){
    const byte *p=data;
    if(n<0 || n>(int)sizeof frame-used){overflow=1;return;}
    while(n--) frame[used++]=*p++;
}
static inline void box(int x,int y,int w,int h,rgb color){
    struct {unsigned short x,y,w,h; rgb color;} cmd={x,y,w,h,color};
    append(&cmd,sizeof cmd);
}
static inline void span(int x,int y,const char *s,int n,rgb color){
    if(n>0){box(x,y,n,0,color);append(s,n);}
}
static inline void label(int x,int y,const char *s,rgb color){
    int n=0;
    while(s[n]) n++;
    span(x,y,s,n,color);
}
static inline void number(int x,int y,int n,rgb color){
    char buf[12]; int i=12;
    do {buf[--i]='0'+n%10;n/=10;} while(n);
    span(x,y,buf+i,12-i,color);
}
static inline void bitmap(int x,int y,int w,int h,int scale,const rgb colors[8],const byte *pixels){
    if(w<1 || h<1 || scale<1 || scale>255 || w>720/scale || h>468/scale){overflow=1;return;}
    box(x,y,w,h,(rgb)scale<<24);
    append(colors,32);
    append(pixels,w*h);
}
static inline int present(void){
    int ok=!overflow && used && invoke(16,frame,used)==1;
    overflow=used=0;
    return ok;
}
static inline void button(int x,int y,int w,const char *s,rgb color){
    box(x,y,w,30,color);
    label(x+10,y+6,s,color==PANEL?INK:BASE);
}
static inline int hit(Event e,int x,int y,int w,int h){
    return e.kind==DOWN && e.x>=x && e.x<x+w && e.y>=y && e.y<y+h;
}
static inline void prompt(void){
    box(119,176,482,117,MINT);
    box(121,178,478,113,BAR);
    label(147,197,"Save changes before closing?",INK);
    button(147,237,110,"Save",MINT);
    button(274,237,137,"Discard",RED);
    button(428,237,139,"Cancel",PANEL);
}
// Shared close dialog. A failed save returns control to the document.
static int asking;
static inline int closing(Event e,int dirty,int (*commit)(void)){
    if(e.kind==CLOSE){if(!dirty) quit(); asking=1;}
    if(!asking) return 0;
    if(hit(e,147,237,110,30)){if(commit()) quit();asking=0;}
    if(hit(e,274,237,137,30)) quit();
    if(hit(e,428,237,139,30)) asking=0;
    return 1;
}
