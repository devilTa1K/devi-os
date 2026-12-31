#pragma once
// DevilTalk graphical SDK v2. One freestanding translation unit per app.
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

static byte frame[18432];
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

// SDK 2. Shared file and settings transfers return a byte count, -1 on
// failure or -2 if creation would overwrite an existing file.
static struct { char name[24]; byte data[8000]; } io;
static inline void copybytes(void *out,const void *in,int n){
    byte *d=out; const byte *s=in;
    while(n-->0) *d++=*s++;
}
static inline int transfer(int mode,int n){
    if(n<0 || n>8000) return -1;
    int r=invoke(16,&io,(mode<<16)+n);
    return r<0?r:r-1;
}
static inline int settings(void *p,int n,int write){
    if(n<1 || n>256) return 0;
    if(write) copybytes(io.data,p,n);
    if(transfer(write?7:8,write?n:0)!=n) return 0;
    if(!write) copybytes(p,io.data,n);
    return 1;
}
static inline int clipboard(void *p,int n,int write){
    if(n<1 || n>2048) return -1;
    return (int)invoke(16,p,((write?9:10)<<16)+n);
}
static int dialog,offset,entries;
static char filename[25];
static const char *message;
static inline int length(const char *p){int i=0;while(p[i])i++;return i;}
static inline void files(int mode,const char *name){
    dialog=mode;offset=0;
    for(int i=0;i<25;i++) filename[i]=0;
    int n=length(name);copybytes(filename,name,n>24?24:n);
    entries=transfer(3,0);
    message=entries<0?"Volume unavailable":"Shared files    /    root";
    entries/=25;
}
static inline void file_panel(void){
    box(95,30,530,406,PANEL);
    box(97,32,526,402,BAR);
    label(115,49,message,GOLD);
    button(437,43,74,"Prev",PANEL);
    button(523,43,74,"Next",PANEL);
    for(int i=0;i<8 && offset+i<entries;i++){
        box(115,83+i*30,482,28,BASE);
        label(124,88+i*30,(char*)io.data+25*(offset+i),INK);
    }
    box(115,330,482,33,BASE);
    label(124,338,filename,MINT);
    box(124+length(filename)*10,338,2,18,MINT);
    button(115,380,144,"Cancel",PANEL);
    button(412,380,185,dialog==4?"Open":dialog==5?"Save as":"Overwrite",dialog==6?RED:MINT);
}
// Returns the selected operation. Caller uses io.name and io.data.
static inline int choose(Event e){
    int n=length(filename);
    if(hit(e,115,380,144,30)){dialog=0;return 0;}
    if(hit(e,437,43,74,30) && offset>=8) offset-=8;
    if(hit(e,523,43,74,30) && offset+8<entries) offset+=8;
    if(hit(e,412,380,185,30) || (e.kind==KEY && e.key==10)){
        if(n){copybytes(io.name,filename,24);return dialog;}
    }
    int i=offset+(e.y-83)/30;
    if(hit(e,115,83,482,240) && i<entries) copybytes(filename,io.data+25*i,25);
    else if(e.kind==KEY){
        if(e.key==8 && n) filename[--n]=0;
        if(e.key>32 && e.key<127 && n<24){filename[n]=e.key;filename[n+1]=0;}
    } else return 0;
    if(dialog==6) dialog=5;
    return 0;
}
static inline int write_shared(int mode,int size){
    int result=transfer(mode,size);
    if(result==-2){
        dialog=6;
        entries=0;
        message="File exists. Replace it?";
        return 0;
    }
    dialog=0;
    return result>=0?1:-1;
}
