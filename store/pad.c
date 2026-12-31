#include "devil.h"
// Small online-only clipboard pad. No clipboard read until an explicit paste.
static char note[2048];
static int count,dirty;
static const char *status="Ready";
static int commit(void){
    if(!save(note,count?count:1)){status="Save failed";return 0;}
    dirty=0;status="Saved";return 1;
}
void _start(void){
    count=load(note,sizeof note);
    if(count<0) quit();
    if(count==1 && !note[0]) count=0;
    for(;;){
        box(0,0,720,468,BASE);
        button(14,8,100,"Copy",PANEL);button(128,8,100,"Paste",PANEL);
        button(242,8,100,"Clear",PANEL);button(606,8,100,"Save",MINT);
        int row=0,col=0,first=0;
        for(int i=0;i<count;i++){
            if(note[i]==10 || ++col==68){row++;col=0;}
        }
        if(row>19) first=row-19;
        row=col=0;
        for(int i=0;i<count;){
            int begin=i;
            while(i<count && note[i]!=10 && i-begin<68)i++;
            col=i-begin;
            if(row>=first) span(18,52+(row-first)*19,note+begin,col,INK);
            if(col==68 || i<count){if(col<68)i++;row++;col=0;}
        }
        box(18+col*10,52+(row-first)*19,2,18,MINT);
        label(18,442,status,dirty?GOLD:MINT);number(580,442,count,INK);label(636,442,"/ 2048",DIM);
        if(asking) prompt();
        present();
        Event e=next();
        if(closing(e,dirty,commit)) continue;
        if(hit(e,606,8,100,30)){commit();continue;}
        if(hit(e,14,8,100,30) || (e.kind==KEY && e.key==3)){
            status=clipboard(note,count,1)>0?"Copied":"Nothing copied";continue;
        }
        if(hit(e,128,8,100,30) || (e.kind==KEY && e.key==22)){
            int n=clipboard(note+count,2048-count,0);
            if(n<=0){status="Empty or too long";continue;}
            count+=n;
        } else if(hit(e,242,8,100,30)){count=0;note[0]=0;}
        else if(e.kind==KEY && e.key==8 && count){note[--count]=0;}
        else if(e.kind==KEY && (e.key==10 || (e.key>=32 && e.key<127)) && count<2048)note[count++]=e.key;
        else continue;
        dirty=1;status="Modified";
    }
}
