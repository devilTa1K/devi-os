#include "devil.h"

enum { LIMIT=7900, ROWS=19, COLS=64 };
typedef struct { char tag; char text[LIMIT]; } Document;
static struct {
    Document data;
    int size,cursor,first,column,changed;
    char name[25];
} tabs[3];
static int tab,searching;
static char find[26],replacement[26];
#define doc tabs[tab].data
#define text doc.text
#define len tabs[tab].size
#define pos tabs[tab].cursor
#define top tabs[tab].first
#define scroll tabs[tab].column
#define dirty tabs[tab].changed
#define path tabs[tab].name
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
    if(tab || *path){files(5,path);return 0;}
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
static void shared(Event e){
    int mode=choose(e);
    if(!mode) return;
    if(mode==4){
        int n=transfer(4,0);
        dialog=0;
        status="Invalid file";
        if(n<0 || n>LIMIT) return;
        for(int i=0;i<n;i++)
            if(io.data[i]!='\n' && (io.data[i]<32 || io.data[i]>126)) return;
        copybytes(text,io.data,n);
        len=n;pos=top=scroll=0;
        status="Opened";
    } else {
        copybytes(io.data,text,len);
        int r=write_shared(mode,len);
        if(!r) return;
        if(r<0){status="Save failed";return;}
        dirty=0;status="Saved";
    }
    copybytes(path,filename,25);
}
static void search(Event e){
    char *field=searching==1?find:replacement;
    int n=length(field);
    if(hit(e,135,181,450,34)){searching=1;return;}
    if(hit(e,135,225,450,34) || (e.kind==KEY && e.key==9)){searching=3-searching;return;}
    if(hit(e,135,280,100,30)){searching=0;return;}
    int replace=hit(e,436,280,140,30);
    if(replace || hit(e,265,280,135,30) || (e.kind==KEY && e.key==10)){
        searching=0;
        int a=length(find),b=length(replacement);
        if(!a) return;
        for(int i=0;i<=len;i++){
            int j=(pos+i)%(len+1),k=0;
            while(k<a && j+k<len && text[j+k]==find[k]) k++;
            if(k!=a) continue;
            if(!replace){pos=j+a;status="Found";return;}
            if(len-a+b>LIMIT){status="Buffer full";return;}
            if(b>a) for(k=len-1;k>=j+a;k--) text[k+b-a]=text[k];
            else for(k=j+a;k<len;k++) text[k+b-a]=text[k];
            copybytes(text+j,replacement,b);
            len+=b-a;pos=j+b;dirty=1;top=0;status="Replaced";return;
        }
        status="No match";return;
    }
    if(e.kind!=KEY) return;
    if(e.key==8 && n) field[n-1]=0;
    if(e.key>=32 && e.key<127 && n<25){field[n]=e.key;field[n+1]=0;}
}
static void edit(Event e){
    if(hit(e,204,6,150,30)){tab=(e.x-204)/50;status=dirty?"Modified":"Ready";return;}
    if(hit(e,358,6,74,30)){
        if(dirty) status="Save first";
        else files(4,"");
        return;
    }
    if(hit(e,436,6,102,30)){files(5,path);return;}
    if(hit(e,542,6,80,30)){searching=1;return;}
    if(e.kind==KEY && e.key==3){
        int i=start(pos),n=end(pos)-i;
        status=clipboard(text+i,n,1)==n?"Line copied":"Copy failed";return;
    }
    if(e.kind==KEY && e.key==22){
        int n=clipboard(io.data,min(2048,LIMIT-len),0);
        if(n<=0){status="Cannot paste";return;}
        for(int j=len-1;j>=pos;j--) text[j+n]=text[j];
        copybytes(text+pos,io.data,n);pos+=n;len+=n;dirty=1;status="Pasted";return;
    }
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
    for(int t=0;t<3;t++){
        box(204+t*50,6,45,30,t==tab?MINT:PANEL);
        number(215+t*50,12,t+1,t==tab?BASE:INK);
        if(tabs[t].changed) box(235+t*50,10,6,6,GOLD);
    }
    button(358,6,74,"Open",PANEL);
    button(436,6,102,"Save as",PANEL);
    button(542,6,80,"Find",PANEL);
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
    label(452,443,*path?path:tab?"Untitled":"Private scratch",DIM);
    if(dialog) file_panel();
    if(searching){
        box(110,128,500,210,BAR);
        label(135,145,"Find and replace   /   Tab to switch",INK);
        for(int i=0;i<2;i++){
            box(135,181+i*44,450,34,BASE);
            label(145,189+i*44,i?"Replace":"Find",searching==i+1?MINT:DIM);
            label(255,189+i*44,i?replacement:find,INK);
        }
        button(135,280,100,"Cancel",PANEL);
        button(265,280,135,"Find next",MINT);
        button(436,280,140,"Replace",GOLD);
    }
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
        if(e.kind==CLOSE){
            dialog=searching=0;
            if(!dirty) for(int i=0;i<3;i++) if(tabs[i].changed){tab=i;break;}
            if(!dirty) quit();
            asking=1;
        } else if(asking){
            if(hit(e,428,237,139,30)) asking=0;
            if(hit(e,147,237,110,30) || hit(e,274,237,137,30)){
                asking=0;
                if(e.x<274 && !commit()) continue;
                dirty=0;
                for(int i=0;i<3;i++) if(tabs[i].changed){tab=i;asking=1;break;}
                if(!asking) quit();
            }
        } else if(dialog) shared(e);
        else if(searching) search(e);
        else edit(e);
    }
}
