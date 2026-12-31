#include "devil.h"

enum { W=112,H=64,S=6 };
static const rgb palette[8]={0xf6f8fc,0x152238,0xe95268,0xffb443,
                             0x27b690,0x3191ee,0x8459ce,0xef80bd};
static struct {byte tag,p[W*H];} doc;
static byte previous[W*H];
static int dirty,undoable,drawing,px,py,brush,color=1;
static const char *status="New";
static int commit(void){
    if(save(&doc,sizeof doc)){dirty=0;status="Saved";return 1;}
    status="Save failed";
    return 0;
}
static void snapshot(void){
    for(int i=0;i<W*H;i++) previous[i]=doc.p[i];
    undoable=1;
}
static void dab(int x,int y){
    for(int j=y-brush;j<=y+brush;j++)
        for(int i=x-brush;i<=x+brush;i++)
            if(i>=0 && j>=0 && i<W && j<H) doc.p[j*W+i]=color;
}
static void stroke(int x,int y){
    int dx=x-px,dy=y-py;
    int ax=dx<0?-dx:dx,ay=dy<0?-dy:dy;
    int n=ax>ay?ax:ay;
    for(int i=0;i<n;i++) dab(px+dx*i/n,py+dy*i/n);
    dab(x,y);
    px=x;py=y;
}
static void paint(Event e){
    if(e.kind==UP || e.kind==DOWN) drawing=0;
    if(hit(e,632,6,78,30)){commit();return;}
    if(hit(e,10,5,272,32)){color=(e.x-10)/34;return;}
    if(hit(e,291,6,95,30)){brush=(brush+1)%3;return;}
    if(hit(e,394,6,68,30)){color=0;return;}
    if(hit(e,470,6,70,30)){
        if(!undoable) return;
        for(int i=0;i<W*H;i++) doc.p[i]=previous[i];
        undoable=0;
    } else if(hit(e,548,6,76,30)){
        snapshot();
        for(int i=0;i<W*H;i++) doc.p[i]=0;
    } else if(hit(e,24,46,W*S,H*S) || (drawing && e.kind==DRAG)){
        if(e.x<24 || e.x>=24+W*S || e.y<46 || e.y>=46+H*S){drawing=0;return;}
        int x=(e.x-24)/S,y=(e.y-46)/S;
        if(e.kind==DOWN){drawing=1;snapshot();px=x;py=y;}
        stroke(x,y);
    } else return;
    dirty=1;status="Modified";
}
static void render(void){
    box(0,0,720,468,BASE);
    box(0,0,720,42,BAR);
    for(int i=0;i<8;i++){
        if(i==color) box(10+i*34,5,32,32,MINT);
        box(13+i*34,8,26,26,palette[i]);
    }
    button(291,6,95,brush==0?"Fine":brush==1?"Medium":"Bold",PANEL);
    button(394,6,68,"Erase",PANEL);
    button(470,6,70,"Undo",undoable?GOLD:PANEL);
    button(548,6,76,"Clear",PANEL);
    button(632,6,78,"Save",MINT);
    bitmap(24,46,W,H,S,palette,doc.p);
    box(0,436,720,32,BAR);
    box(0,436,6,32,dirty?GOLD:MINT);
    label(16,443,status,dirty?GOLD:MINT);
    box(235,443,18,18,palette[color]);
    label(265,443,color?"Brush":"Eraser",INK);
    number(345,443,brush*2+1,MINT);
    label(365,443,"px",DIM);
    label(500,443,"112 x 64   Zoom 600%",DIM);
    if(asking) prompt();
    present();
}
void _start(void){
    int n=load(&doc,sizeof doc);
    if(n && (n!=(int)sizeof doc || doc.tag!='P')) quit();
    if(n) status="Opened";
    doc.tag='P';
    for(;;){
        render();
        Event e=next();
        if(!closing(e,dirty,commit)) paint(e);
    }
}
