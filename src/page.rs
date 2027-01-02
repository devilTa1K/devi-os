//! Bounded, non-executing ASCII HTTP preview. No subresource fetching.
pub const WIDTH:usize=64;
pub const ROWS:usize=16;
pub const PAGES:usize=8;
const CAP:usize=WIDTH*ROWS*PAGES;

// Render markup as plain text. Ignore controls, tags and script/style bodies.
// This is a preview, not an HTML DOM or a general character set decoder.
#[cfg(test)]
pub fn render(input:&[u8], output:&mut [u8;CAP])->usize {
    render_links(input,output,|_,_|{})
}

// Put each anchor on its own line. Only quoted hrefs are navigable.
fn href(mut rest:&[u8])->Option<&[u8]>{
    while !rest.is_empty(){
        rest=rest.trim_ascii_start();
        let eq=rest.iter().position(|&b|b==b'=')?;
        let key=rest[..eq].trim_ascii();
        rest=rest[eq+1..].trim_ascii_start();
        let quote=*rest.first()?;
        if !matches!(quote,34|39){return None;}
        rest=&rest[1..];
        let end=rest.iter().position(|&b|b==quote)?;
        if key.eq_ignore_ascii_case(b"href"){return Some(&rest[..end]);}
        rest=&rest[end+1..];
    }
    None
}

pub fn render_links(input:&[u8],output:&mut [u8;CAP],mut link:impl FnMut(usize,&[u8]))->usize{
    output.fill(b' ');
    let mut n=0;
    let mut input=input;
    let mut hidden:&[u8]=b"";
    while !input.is_empty() && n<CAP {
        let byte=input[0];
        input=&input[1..];
        if byte==b'<' && input.first().is_some_and(|b|b.is_ascii_alphabetic() || b"/!?".contains(b)) {
            let Some(end)=input.iter().position(|&c|c==b'>') else {break;};
            let attrs=&input[..end];
            let tag=input[..end].split(|c|c.is_ascii_whitespace()).next().unwrap_or_default();
            input=&input[end+1..];
            if !hidden.is_empty() {
                if tag.eq_ignore_ascii_case(hidden) {hidden=b"";}
                continue;
            }
            if tag.eq_ignore_ascii_case(b"a") || tag.eq_ignore_ascii_case(b"/a"){
                n=n.div_ceil(WIDTH)*WIDTH;
                if n<CAP && tag.len()==1 {
                    if let Some(url)=href(&attrs[1..]){link(n/WIDTH,url);}
                }
                continue;
            }
            if tag.eq_ignore_ascii_case(b"script") {hidden=b"/script";}
            if tag.eq_ignore_ascii_case(b"style") {hidden=b"/style";}
            if [b"br".as_slice(),b"br/",b"p",b"div",b"li",b"h1",b"h2",b"/h1",b"/h2"].iter()
                .any(|s|tag.eq_ignore_ascii_case(s)) {
                n=n.div_ceil(WIDTH)*WIDTH;
            }
            continue;
        }
        if !hidden.is_empty() || byte==b'\r' {continue;}
        if byte==b'\n' {n=(n/WIDTH+1)*WIDTH;continue;}
        if byte==b'&' {
            let mut matched=false;
            for (entity,ch) in [(&b"amp;"[..],38), (b"lt;",60),(b"gt;",62),(b"quot;",34),(b"nbsp;",32),(b"#39;",39)]{
                if let Some(tail)=input.strip_prefix(entity){
                    output[n]=ch;n+=1;input=tail;matched=true;break;
                }
            }
            if matched{continue;}
        }
        output[n]=match byte {32..=126=>byte,b'\t'=>b' ',_=>b'.'};
        n+=1;
    }
    n
}

#[test]
fn preview_never_executes_or_overruns() {
    let mut out=[0;CAP];
    let n=render(b"<h1>OS</h1><SCRIPT type='x'>hidden()</SCRIPT><p>safe\0",&mut out);
    assert_eq!(&out[..2],b"OS");
    assert_eq!(&out[WIDTH..n],b"safe.");
    assert_eq!(render(&[b'x';CAP+1],&mut out),CAP);
    assert_eq!(render(&[b'\n';CAP],&mut out),CAP);
    assert_eq!(render(b"2 < 3",&mut out),5);
}

#[test]
fn anchor_rows_and_entities(){
    let mut out=[0;CAP];
    let mut rows=Vec::new();
    render_links(br#"<script><a href="/trap">bad</a></script>A &amp; B<a class="x" HREF='/next'>Next</a>"#,&mut out,|i,u|rows.push((i,u.to_vec())));
    assert_eq!(rows,vec![(1,b"/next".to_vec())]);
    assert_eq!(&out[..5],b"A & B");
}
