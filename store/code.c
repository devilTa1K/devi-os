#include "devil.h"

enum { LIMIT=7900, ROWS=19, COLS=64 };
typedef struct { char tag; char text[LIMIT]; } Document;
static Document doc;
#define text doc.text
static int len,pos,top,scroll,dirty;
static const char *status="New";
static int start(int i){
    while(i && text[i-1]!='\n') i--;
    return i;
}
static int end(int i){
    while(i<len && text[i]!='\n') i++;
    return i;
}
static int min(int a,int b){return a<b?a:b;}
static int commit(void){
    if(save(&doc,len+1)){dirty=0;status="Saved";return 1;}
    status="Save failed";
    return 0;
}
static void insert(int ch){
    if(len==LIMIT){status="Buffer full";return;}
    for(int j=len;j>pos;j--) text[j]=text[j-1];
    text[pos++]=ch;
    len++;
    dirty=1;
    status="Modified";
}
static void edit(Event e){
    int line=start(pos),col=pos-line,last=end(pos);
    if(hit(e,632,6,78,30)){commit();return;}
    if(hit(e,8,6,88,30)){pos=0;return;}
    if(hit(e,104,6,88,30)){pos=len;return;}
    if(hit(e,60,48,650,ROWS*20)){
        int i=top;
        for(int j=0;j<(e.y-48)/20 && i<len;j++) i=min(len,end(i)+1);
        pos=min(end(i),i+scroll+(e.x-60)/10);
        return;
    }
    if(e.kind!=KEY) return;
    int k=e.key;
    if(k==LEFT && pos) pos--;
    else if(k==RIGHT && pos<len) pos++;
    else if(k==NORTH && line) pos=min(line-1,start(line-1)+col);
    else if(k==SOUTH && last<len) pos=min(end(last+1),last+1+col);
    else if((k==8 && pos) || (k==127 && pos<len)){
        if(k==8) pos--;
        len--;
        for(int j=pos;j<len;j++) text[j]=text[j+1];
        dirty=1;
        status="Modified";
    } else if(k=='\t'){insert(' ');insert(' ');}
    else if((k>=32 && k<127) || k=='\n') insert(k);
}
// Style each visible line in runs. Limit transitions even on dense input.
static void syntax(int i,int last,int y){
    int x=60,runs=0,quote=0,comment=0;
    while(i<last){
        int ch=text[i],j=i+1;
        rgb color=INK;
        if(!quote && (ch=='#' || (ch=='/' && j<last && text[j]=='/'))) comment=1;
        if(comment){color=0x73c499;j=last;}
        else if(ch=='"'){quote=!quote;color=GOLD;}
        else if(quote) color=GOLD;
        else if(ch>='0' && ch<='9') color=0xd9a5ff;
        else if(ch=='(' || ch==')' || ch=='{' || ch=='}') color=MINT;
        else while(j<last && (text[j]==' ' || (text[j]>='a' && text[j]<='z'))) j++;
        if(++runs==30) j=last;
        span(x,y,text+i,j-i,color);
        x+=10*(j-i);i=j;
    }
}
static void render(void){
    int line=start(pos),col=pos-line;
    if(line<top || top>len) top=line;
    int first=line;
    for(int n=1;n<ROWS && first;n++) first=start(first-1);
    if(top<first) top=first;
    if(col<scroll) scroll=col;
    if(col>=scroll+COLS) scroll=col-COLS+1;
    int num=1,active=1;
    for(int j=0;j<top;j++) num+=text[j]=='\n';
    box(0,0,720,468,BASE);
    box(0,0,720,42,BAR);
    button(8,6,88,"Top",PANEL);
    button(104,6,88,"End",PANEL);
    label(220,12,"scratch.rs",INK);
    button(632,6,78,"Save",MINT);
    box(0,48,50,380,BAR);
    int i=top;
    for(int r=0;r<ROWS && i<=len;r++,num++){
        int y=48+20*r,last=end(i);
        if(i==line){
            active=num;
            box(50,y,665,20,0x182c43);
            box(60+(col-scroll)*10,y,2,19,MINT);
        }
        number(5,y+1,num,i==line?MINT:DIM);
        syntax(i+scroll,min(last,i+scroll+COLS),y+1);
        i=last+1;
    }
    box(0,436,720,32,BAR);
    box(0,436,6,32,dirty?GOLD:MINT);
    label(16,443,status,dirty?GOLD:MINT);
    label(216,443,"Ln",DIM);number(246,443,active,INK);
    label(316,443,"Col",DIM);number(356,443,col+1,INK);
    number(499,443,len,INK);label(545,443,"/ 7900   ASCII",DIM);
    if(asking) prompt();
    present();
}
void _start(void){
    int n=load(&doc,sizeof doc);
    if(n<0 || (n && doc.tag!='C')) quit();
    doc.tag='C';
    if(n){len=n-1;status="Opened";}
    for(;;){
        render();
        Event e=next();
        if(!closing(e,dirty,commit)) edit(e);
    }
}
