//! Signed-in console tools for shared evidence. Never run the inspected bytes.
use crate::{audit, evidence, files, shell::{label_num,out}, tree::{FILE,Result}, CYAN,GRAY,RED,WHITE};
use sha2::{Digest,Sha256};

fn offset(field:Option<&str>)->Result<usize> {
    field.unwrap_or("0").parse().map_err(|_| &b"Invalid decimal offset"[..])
}

fn inspect(args:&str)->Result<()> {
    let mut fields=args.split_ascii_whitespace();
    let action=fields.next().unwrap_or("help");
    if action=="help" {
        out(b"case info|hash|pcap /file",WHITE);
        out(b"case hex /file [byte]",WHITE);
        out(b"copy|report|verify /file N",WHITE);
        out(b"case time [events back]",WHITE);
        out(b"case recover /lost HOME",WHITE);
        return Ok(());
    }
    if action=="time" {
        let back=offset(fields.next())?;
        if fields.next().is_some(){return Err(b"case time [events back]");}
        let (seq,tick,line,ok)=audit::timeline(back).ok_or(&b"Outside retained log"[..])?;
        out(&label_num(b"Event ",seq),CYAN);
        out(&label_num(b"Ticks ",tick),WHITE);
        out(&line,WHITE);
        if ok {out(b"Retained chain verified",CYAN);} else {out(b"BROKEN retained chain",RED);}
        return Ok(());
    }
    let path=fields.next().ok_or(&b"Need /shared-path"[..])?;
    if !path.starts_with('/') || path[1..].split('/').any(|p|matches!(p,""|"."|"..")) {
        return Err(b"Use absolute shared path");
    }
    let extra=fields.next();
    if action=="recover" {
        if !crate::shell::operator_active() {
            audit::record(audit::SESSION,0,3);
            return Err(b"Operator required");
        }
        let name=extra.ok_or(&b"Need home filename"[..])?.as_bytes();
        if fields.next().is_some(){return Err(b"Try case help");}
        #[cfg(not(feature="notes-disk"))]
        { let _=name; return Err(b"Disk required"); }
        #[cfg(feature="notes-disk")]
        return files::inspect_shared(|store,generation| {
            files::case_create(name,|dst| {
                let n=crate::volume::deleted(store,generation,path.as_bytes(),dst)?;
                if !crate::shell::operator_active(){return Err(b"Session expired");}
                Ok(n)
            })?;
            audit::record(audit::SESSION,0,12);
            out(b"Recovered to home",CYAN);
            out(&label_num(b"From generation ",generation-1),WHITE);
            Ok(())
        }).ok_or(&b"Shared disk offline"[..])?;
    }
    if fields.next().is_some() || (extra.is_some() && !matches!(action,"hex"|"copy"|"report"|"verify")) {
        return Err(b"Try case help");
    }
    files::inspect_shared(|store,generation| -> Result<()> {
        let id=store.tree.resolve(path.as_bytes())?;
        let node=store.tree.nodes[id];
        if node.kind!=FILE {return Err(b"Need a shared file");}
        let data=&store.data[id][..node.size as usize];
        let digest:[u8;32]=Sha256::digest(data).into();
        if digest!=node.digest {return Err(b"Source digest mismatch");}
        let mut hash=[0;64];
        evidence::hex(&digest,&mut hash);
        match action {
            "info"=>{
                out(evidence::identify(data),CYAN);
                out(&label_num(b"Bytes ",data.len() as u64),WHITE);
                out(&label_num(b"Inode ",id as u64),WHITE);
                out(&label_num(b"Volume generation ",generation),GRAY);
            }
            "hash"=>{
                out(b"SHA-256",CYAN);
                for line in hash.chunks(24){out(line,WHITE);}
            }
            "hex"=>{
                let start=offset(extra)?;
                if start>=data.len(){return Err(b"End of file");}
                for (i,chunk) in data[start..].chunks(7).take(4).enumerate() {
                    out(&evidence::row((start+7*i) as u16,chunk),WHITE);
                }
            }
            "pcap"=>{
                let r=evidence::pcap(data)?;
                out(alloc::format!("Frames {} Bytes {}",r.packets,r.bytes).as_bytes(),CYAN);
                out(&label_num(b"IPv4 TCP ",r.tcp),WHITE);
                out(&label_num(b"IPv4 UDP ",r.udp),WHITE);
                out(alloc::format!("Other {} Short {}",r.other,r.short).as_bytes(),GRAY);
            }
            "copy"|"report"|"verify"=>{
                let name=extra.ok_or(&b"Need home filename"[..])?.as_bytes();
                if action=="verify" {
                    files::case_read(name,|copy|->Result<()> {
                        if copy!=data {return Err(b"Evidence differs");}
                        Ok(())
                    })?;
                    out(b"Evidence matches",CYAN);
                } else if action=="copy" {
                    files::case_create(name,|dst|->Result<usize> {
                        if data.len()>dst.len(){return Err(b"Copy exceeds home limit");}
                        dst[..data.len()].copy_from_slice(data);
                        Ok(data.len())
                    })?;
                    out(b"Evidence copied to home",CYAN);
                } else {
                    let text=alloc::format!(
                        "DevilTalk report v1\nShared path {}\nVolume generation {}\nInode {}\nBytes {}\nSignature {}\nGuest ticks {}\nSHA-256 {}\n",
                        path,generation,id,data.len(),core::str::from_utf8(evidence::identify(data)).unwrap(),
                        crate::interrupts::ticks(),core::str::from_utf8(&hash).unwrap());
                    files::case_create(name,|dst|{
                        dst[..text.len()].copy_from_slice(text.as_bytes());
                        Ok(text.len())
                    })?;
                    out(b"Report saved to home",CYAN);
                }
            }
            _=>return Err(b"Try case help"),
        }
        Ok(())
    }).ok_or(&b"Shared disk offline"[..])?
}

pub fn command(arg:&[u8],signed_in:bool) {
    if !signed_in {
        audit::record(audit::SESSION,0,3);
        out(b"Login required for case",RED);
        return;
    }
    if let Err(msg)=inspect(core::str::from_utf8(arg).unwrap_or("")) {out(msg,RED);}
}
