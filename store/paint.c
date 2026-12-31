#include "devil.h"

enum { W=160,H=90,S=4,X=40,Y=72,N=W*H };
static const rgb palette[8]={0xf6f8fc,0x152238,0xe95268,0xffb443,
                             0x27b690,0x3191ee,0x8459ce,0xef80bd};
static byte pixels[N],previous[N];
static int dirty,undoable,drawing,px,py,brush,color=1,tool;
static const char *status="New";
static void pack(byte *out){
    for(int i=0;i<N;i+=2) out[i/2]=(pixels[i]<<4)|pixels[i+1];
}
static int commit(void){
    io.data[0]='Q';pack(io.data+1);
    if(save(io.data,1+N/2)){
        byte prefs[2]={brush,color};
        dirty=0;status=settings(prefs,2,1)?"Saved":"Prefs failed";return 1;
    }
    status="Save failed";return 0;
}
static void restore(int n){
    if(!n) return;
    if(n==7169 && io.data[0]=='P'){
        for(int i=0;i<7168;i++) pixels[(i/112)*W+i%112]=io.data[1+i]&7;
    } else if(n==1+N/2 && io.data[0]=='Q'){
        for(int i=0;i<N;i++) pixels[i]=(io.data[1+i/2]>>(i%2?0:4))&7;
    } else quit();
    status="Opened";
}
static void export_image(Event e){
    int mode=choose(e);
    if(!mode) return;
    // Windows 4-bit indexed BMP, top-down, 16 BGRA palette entries.
    enum { START=118, SIZE=START+N/2 };
    const unsigned header[]={40,W,(unsigned)-H,0x40001,0,N/2,0,0,16,0};
    for(int i=0;i<START;i++) io.data[i]=0;
    io.data[0]='B';io.data[1]='M';io.data[2]=SIZE&255;io.data[3]=SIZE>>8;
    io.data[10]=START;
    copybytes(io.data+14,header,40);copybytes(io.data+54,palette,32);
    pack(io.data+START);
    int ok=write_shared(mode,SIZE);
    if(ok) status=ok>0?"Exported":"Export failed";
}
static void snapshot(void){
    copybytes(previous,pixels,N);
    undoable=1;
}
static void dab(int x,int y){
    for(int j=y-brush;j<=y+brush;j++)
        for(int i=x-brush;i<=x+brush;i++)
            if(i>=0 && j>=0 && i<W && j<H) pixels[j*W+i]=color;
}
static void stroke(int x0,int y0,int x,int y){
    int dx=x-x0,dy=y-y0;
    int ax=dx<0?-dx:dx,ay=dy<0?-dy:dy;
    int n=ax>ay?ax:ay;
    for(int i=0;i<n;i++) dab(x0+dx*i/n,y0+dy*i/n);
    dab(x,y);
}
static void flood(int at){
    int old=pixels[at],changed;
    if(old==color) return;
    pixels[at]=8;
    // Alternate scan directions to keep the fill off the one-page stack.
    int forward=1;
    do{
        changed=0;
        for(int j=0;j<N;j++){
            int i=forward?j:N-j-1;
            if(pixels[i]==old && ((i%W && pixels[i-1]==8) ||
                (i%W!=W-1 && pixels[i+1]==8) || (i>=W && pixels[i-W]==8) ||
                (i<N-W && pixels[i+W]==8))){pixels[i]=8;changed=1;}
        }
        forward=!forward;
    }while(changed);
    for(int i=0;i<N;i++) if(pixels[i]==8) pixels[i]=color;
}
static void paint(Event e){
    if(e.kind==UP || e.kind==DOWN) drawing=0;
    if(hit(e,632,6,78,30)){commit();return;}
    if(hit(e,10,5,272,32)){color=(e.x-10)/34;return;}
    if(hit(e,291,6,95,30)){brush=(brush+1)%3;return;}
    if(hit(e,394,6,68,30)){color=0;tool=0;return;}
    if(hit(e,40,39,400,30)){tool=(e.x-40)/100;return;}
    if(hit(e,530,39,150,30)){files(5,"drawing.bmp");return;}
    if(hit(e,470,6,70,30)){
        if(!undoable) return;
        for(int i=0;i<N;i++){byte a=pixels[i];pixels[i]=previous[i];previous[i]=a;}
        undoable=3-undoable;
    } else if(hit(e,548,6,76,30)){
        snapshot();
        for(int i=0;i<N;i++) pixels[i]=0;
    } else if(hit(e,X,Y,W*S,H*S) || (drawing && e.kind==DRAG)){
        if(e.x<X || e.x>=X+W*S || e.y<Y || e.y>=Y+H*S){drawing=0;return;}
        int x=(e.x-X)/S,y=(e.y-Y)/S;
        if(e.kind==DOWN){drawing=tool!=3;snapshot();px=x;py=y;}
        if(tool==3) flood(y*W+x);
        else{
            if(tool) copybytes(pixels,previous,N);
            if(tool==2){
                stroke(px,py,x,py);stroke(x,py,x,y);
                stroke(x,y,px,y);stroke(px,y,px,py);
            }else stroke(px,py,x,y);
            if(!tool){px=x;py=y;}
        }
    } else return;
    dirty=1;status="Modified";
}
static void render(void){
    box(0,0,720,468,BASE);
    box(0,0,720,37,BAR);
    for(int i=0;i<8;i++){
        if(i==color) box(10+i*34,5,32,32,MINT);
        box(13+i*34,8,26,26,palette[i]);
    }
    button(291,6,95,brush==0?"Fine":brush==1?"Medium":"Bold",PANEL);
    button(394,6,68,"Erase",PANEL);
    button(470,6,70,undoable==2?"Redo":"Undo",undoable?GOLD:PANEL);
    button(548,6,76,"Clear",PANEL);
    button(632,6,78,"Save",MINT);
    for(int i=0;i<4;i++) button(40+i*100,39,96,i==0?"Freehand":i==1?"Line":i==2?"Box":"Fill",i==tool?MINT:PANEL);
    button(530,39,150,"Export BMP",PANEL);
    bitmap(X,Y,W,H,S,palette,pixels);
    box(0,436,720,32,BAR);
    box(0,436,6,32,dirty?GOLD:MINT);
    label(16,443,status,dirty?GOLD:MINT);
    box(235,443,18,18,palette[color]);
    label(265,443,color?"Brush":"Eraser",INK);
    number(345,443,brush*2+1,MINT);label(365,443,"px",DIM);
    label(500,443,"160 x 90   Zoom 400%",DIM);
    if(asking) prompt();
    if(dialog) file_panel();
    present();
}
void _start(void){
    byte prefs[2];
    if(settings(prefs,2,0)){brush=prefs[0]%3;color=prefs[1]%8;}
    restore(load(io.data,8000));
    for(;;){
        render();
        Event e=next();
        if(e.kind==CLOSE) dialog=0;
        if(dialog) export_image(e);
        else if(!closing(e,dirty,commit)) paint(e);
    }
}
