"""Проверка набора Anywhere и подготовка атомарной публикации через Git."""
from pathlib import Path
import datetime as dt, json, hashlib, re, sys, time, urllib.request, os, ipaddress
P=Path('direct.arrs')
state=Path('state.json')
source='https://raw.githubusercontent.com/kyoresuas/ru-direct/release/'
exclusions='https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/inside-raw.lst'
digest=lambda b:hashlib.sha256(b).hexdigest()
deny=set('chatgpt.com openai.com youtube.com googlevideo.com youtubei.googleapis.com gemini.google.com antigravity.google antigravity.google.com tiktok.com tiktokcdn.com musical.ly discord.com telegram.org t.me whatsapp.com instagram.com x.com amazon.com target.com urbanoutfitters.com tracker-api.vk-analytics.ru ymetrica1.com r.mradx.net stat-api.gismeteo.net ads-preview.website.yandexcloud.net'.split())
deny.update('generativelanguage.googleapis.com geller-pa.googleapis.com proactivebackend-pa.googleapis.com bard.google.com aistudio.google.com tiktokv.com telegram.me tdesktop.com ytimg.com youtu.be cdninstagram.com whatsapp.net twitter.com oaiusercontent.com oaistatic.com fbcdn.net'.split())
wide=set('google.com googleapis.com googleusercontent.com apple.com amazonaws.com cloudfront.net github.io github.com pages.dev workers.dev cloudflare.com appspot.com yandexcloud.net storage.yandexcloud.net co.uk com.ru net.ru org.ru com.am'.split())
required='mts.ru mtsbank.ru mtsdengi.ru dbo-dengi.online exibank.ru tvoyodbo.online api-m.rustore.ru apps.rustore.ru static-m.rustore.ru backapi.rustore.ru esia.gosuslugi.ru goskey.ru pochta.ru yota.ru nspk.ru ozonbank.ru alfabank.ru sberbank.ru tbank.ru music.apple.com play.google.com docs.google.com ticketon.am flyone.eu viva.am'.split()
nets=['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16']
def check(ok):
 if not ok: raise ValueError('Проверка не пройдена. Публикация остановлена.')
def parents(x):
 a=x.split('.')
 return {'.'.join(a[i:]) for i in range(len(a))}
def valid(d):
 return '.' in d and len(d)<=253 and d.isascii() and all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',x) for x in d.split('.')) and not d.split('.')[-1].isdigit()
def render(ds):
 return ('name = Direct\nrouting = 1\n'+''.join('2, '+d+'\n' for d in sorted(ds))+''.join('0, '+x+'\n' for x in nets)).encode()
def verify(body):
 ds={x[3:] for x in body.decode('ascii').splitlines() if x.startswith('2, ')}
 check(800<=len(ds)<=1800 and body==render(ds) and not ds&wide)
 check(all(valid(x) and parents(x)&ds=={x} and not parents(x)&deny for x in ds))
 check(not any(parents(x)&ds for x in deny))
 check(all(parents(x)&ds for x in required))
 check(all(ipaddress.ip_network(n).is_private for n in nets))
 # Проверяем все закреплённые исключения и совпадения на границах доменов.
 keep=Path('keep.txt').read_bytes()
 check(digest(keep)=='d2147a21fe743c1da1a5ebb4c2bb95a519af65394bb8d234d6823c32f94435e5')
 locked=set(keep.decode('ascii').split())|set(required)
 check(all(parents(d)&ds for d in locked))
 check(not any(parents(d+'.example.org')&ds for d in locked))
 check(not any(parents(d)&ds for d in wide))
 # Независимый разбор подмножества ARRS с проверкой каждой строки.
 lines=body.decode('utf-8').splitlines()
 check(lines[:2]==['name = Direct','routing = 1'] and len(lines)-2<=200000)
 hosts=set()
 addresses=[]
 for line in lines[2:]:
  kind,value=map(str.strip,line.split(',',1))
  check(kind in ('0','2') and value)
  if kind=='0':addresses.append(str(ipaddress.IPv4Network(value,strict=True)))
  else:hosts.add(value)
 check(hosts==ds and addresses==nets and len(lines)==len(hosts)+5)
 return ds
def get(u):
 for n in range(3):
  try:
   with urllib.request.urlopen(u,timeout=15) as f:
    check(f.status==200 and f.geturl()==u)
    b=f.read(2000001)
    check(0<len(b)<=2000000)
    return b
  except Exception:
   if n==2:raise
   time.sleep(3*(n+1))
def make(old,raw,blocked,meta):
 check(meta['sha256']==digest(raw) and meta['size']==len(raw))
 b=set(raw.decode().split())
 a={d.lower().lstrip('.') for d in blocked.decode().split()}
 check(3000<=len(b)<=15000 and 900<=len(a)<=30000 and all(valid(d) for d in b))
 check({'instagram.com','googlevideo.com','chatgpt.com'}<=a)
 check(all(valid(d) or re.fullmatch('[a-z]{2}',d) for d in a))
 fixed=set(Path('keep.txt').read_text().split())
 ban=a|deny
 ancestors=set().union(*(parents(x) for x in ban))
 ds={d for d in b|fixed if d not in wide|ancestors and not parents(d)&ban}
 ds={d for d in ds if d in old or d in fixed or d.endswith(('.ru','.xn--p1ai'))}
 ds={d for d in ds if parents(d)&ds=={d}}
 body=render(ds)
 verify(body)
 check(not any(parents(d)&ds for d in ban))
 check(not any(parents(d)&ban for d in ds))
 check(not any(set(d.split('.'))&{'analytics','tracker','telemetry','ads','metrika','pixel'} for d in ds-old))
 print('Добавлено',len(ds-old),'удалено',len(old-ds))
 check(len(ds-old)<=60 and len(old-ds)<=40)
 check(not any(x in (parents(y)-{y}) for x in ds-old for y in old))
 check(all(d.endswith(('.ru','.xn--p1ai')) for d in ds-old if d not in fixed))
 return body
def main(day):
 st=json.loads(state.read_text())
 for f in [P,Path('backup.arrs'),Path('seed.arrs')]:
  try:
   body=f.read_bytes()
   check(digest(body)==st['hash'] or f.name=='seed.arrs' and digest(body)==st['seed'])
   old=verify(body)
   break
  except (OSError,ValueError):continue
 else:raise ValueError('Нет проверенной копии')
 print('Проверено доменов',len(old),'и сетей',len(nets))
 if '--probe' in sys.argv:
  url='https://raw.githubusercontent.com/'+os.environ['GITHUB_REPOSITORY']+'/main/direct.arrs'
  for i in range(4):
   if get(url+'?check='+os.environ['GITHUB_RUN_ID']+'-'+str(i))==body:return
   time.sleep(15)
  raise ValueError('Контрольное чтение не совпало')
 if not P.exists() or P.read_bytes()!=body or not Path('backup.arrs').exists() or Path('backup.arrs').read_bytes()!=body:
  P.write_bytes(body)
  Path('backup.arrs').write_bytes(body)
  st['hash']=digest(body)
 elif (day-dt.date.fromisoformat(st['last'])).days>=14:
  obj=json.loads(get(source+'manifest.json'))
  stamp=dt.datetime.fromisoformat(obj['generatedAt'].replace('Z','+00:00')).date()
  check(-1<=(day-stamp).days<=14)
  def walk(v):
   if isinstance(v,dict):
    if v.get('name')=='ru-standard.domains.txt':yield v
    for x in v.values():yield from walk(x)
   elif isinstance(v,list):
    for x in v:yield from walk(x)
  meta=next(walk(obj['tiers']['ru-standard']))
  new=make(old,get(source+meta['name']),get(exclusions),meta)
  Path('previous.arrs').write_bytes(body)
  P.write_bytes(new)
  Path('backup.arrs').write_bytes(new)
  st.update(last=str(day),hash=digest(new))
 state.write_text(json.dumps(st,sort_keys=True)+'\n')
if __name__=='__main__':main(dt.datetime.now(dt.timezone.utc).date())
