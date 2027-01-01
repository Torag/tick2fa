const $ = id => document.getElementById(id);
const panel = document.querySelector('.panel');
const services = [
  ['GitHub','<use href="#github"/>',482193],
  ['Google','<path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5 5 0 0 1-2.2 3.3v2.76h3.57c2.09-1.92 3.27-4.74 3.27-8.07Z"/><path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.29-2.68l-3.57-2.76A6.6 6.6 0 0 1 5.85 14H2.18v2.84A11 11 0 0 0 12 23Z"/><path fill="#FBBC05" d="M5.85 14a6.6 6.6 0 0 1 0-4V7.16H2.18a11 11 0 0 0 0 9.68Z"/><path fill="#EA4335" d="M12 5.4c1.62 0 3.07.56 4.21 1.64l3.15-3.15A11 11 0 0 0 2.18 7.16L5.85 10A6.56 6.56 0 0 1 12 5.4Z"/>',736054],
  ['Figma','<circle fill="#f24e1e" cx="8" cy="4" r="4"/><path fill="#f24e1e" d="M8 0h4v8H8z"/><path fill="#ff7262" d="M12 0h4a4 4 0 0 1 0 8h-4Z"/><path fill="#a259ff" d="M12 8H8a4 4 0 0 0 0 8h4Z"/><circle fill="#1abcfe" cx="16" cy="12" r="4"/><path fill="#0acf83" d="M12 16H8a4 4 0 1 0 4 4Z"/>',195820]
];
let masked = false, last = -1, codes = [], reset;
const start = Date.now();
const rows = services.map(([name,icon],index)=>{
  const row = document.createElement('div');
  row.className='row';
  row.innerHTML='<div class="service"><svg viewBox="0 0 24 24">'+icon+'</svg></div><div class="account"><strong>'+name+'</strong><small>alex@example.com</small><div class="digits"></div></div><div class="timer" aria-hidden="true"><span></span></div><button class="copy" aria-label="Copy '+name+' sample code"><svg viewBox="0 0 24 24"><use href="#copy"/></svg></button>';
  $('rows').append(row);
  const copy=row.querySelector('button');
  copy.onclick=async()=>{
    tick();
    const value=codes[index];
    try {
      await navigator.clipboard.writeText(value);
      $('message').textContent=name+' sample code copied';
      copy.querySelector('use').setAttribute('href','#check');
    } catch {
      $('message').textContent='Copy sample manually: '+value;
    }
    clearTimeout(reset);
    reset=setTimeout(()=>{
      $('message').textContent='Live demo · Sample codes only';
      document.querySelectorAll('.copy use').forEach(x=>x.setAttribute('href','#copy'));
    },2500);
  };
  return row;
});
function tick(){
  const elapsed=Math.max(0,Math.floor((Date.now()-start)/1000))+6;
  const period=Math.floor(elapsed/30),left=30-elapsed%30;
  if(last!==period){
    codes=services.map(([, ,seed],i)=>String((seed+period*(139567+i*71234))%1000000).padStart(6,'0'));
    last=period;
  }
  panel.style.setProperty('--angle',left*12+'deg');
  rows.forEach((row,i)=>{
    row.querySelector('.timer span').textContent=left;
    row.querySelector('.digits').textContent=masked?'••• •••':codes[i].slice(0,3)+' '+codes[i].slice(3);
  });
}
tick();setInterval(tick,1000);
$('mask').onclick=()=>{
  masked=panel.classList.toggle('masked');
  $('mask').setAttribute('aria-label',masked?'Show sample codes':'Hide sample codes');
  tick();
};
$('theme').onclick=()=>$('theme').setAttribute('aria-pressed',String(panel.classList.toggle('dark')));
function toggle(open){
  $('nav').classList.toggle('open',open);
  $('menu').setAttribute('aria-expanded',String(open));
  $('menu').textContent=open?'×':'☰';
}
$('menu').onclick=()=>toggle(!$('nav').classList.contains('open'));
$('nav').onclick=()=>toggle(false);
document.addEventListener('keydown',e=>{if(e.key==='Escape')toggle(false)});
