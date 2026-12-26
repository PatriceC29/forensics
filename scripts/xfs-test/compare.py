import sys
tag=sys.argv[1]
ref={}
for l in open(f'{tag}.sha',encoding='utf-8',errors='surrogateescape'):
    h,_,p=l.rstrip('\n').partition('  ')
    ref[p]=h
mine={}; links={}
for l in open(f'/private/tmp/xfs_out/{tag}.manifest',encoding='utf-8',errors='surrogateescape'):
    l=l.rstrip('\n')
    if l.startswith('link  '):
        t,_,p=l[6:].rpartition('  .')
        links['.'+p]=t
    else:
        h,sz,p=l.split('  ',2)
        mine[p]=h
print(len(ref),len(mine),'only ref',len(set(ref)-set(mine)),'only mine',len(set(mine)-set(ref)))
bad=[p for p in ref if p in mine and ref[p]!=mine[p]]
print('hash mismatches',len(bad),bad[:5])
rl={}
for l in open(f'{tag}.links',encoding='utf-8',errors='surrogateescape'):
    t,_,p=l.rstrip('\n')[6:].rpartition('  ')
    rl[p]=t
d=[(p,rl[p],links.get(p)) for p in rl if links.get(p)!=rl[p]]
print('links',len(rl),len(links),'diff',len(d),d[:3])
