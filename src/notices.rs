//! Session-only desktop events. Avoid storing document contents or paths.
use crate::dpm::Name;
use spin::Mutex;
#[derive(Clone,Copy)]
pub struct Item {pub app:Name,pub text:&'static [u8],pub error:bool}
const EMPTY:Item=Item{app:Name::EMPTY,text:b"",error:false};
static LOG:Mutex<([Item;5],bool)>=Mutex::new(([EMPTY;5],false));

pub fn post(app:Name,text:&'static [u8],error:bool){
    if !crate::shell::operator_active(){return;}
    let mut log=LOG.lock();
    log.0.rotate_right(1);
    log.0[0]=Item{app,text,error};
    log.1=true;
    crate::mouse::redraw();
}
pub fn unread()->bool {crate::shell::operator_active() && LOG.lock().1}
pub fn read()->[Item;5] {
    if !crate::shell::operator_active(){return [EMPTY;5];}
    let mut log=LOG.lock();
    log.1=false;
    log.0
}
pub fn clear(){*LOG.lock()=([EMPTY;5],false);}
