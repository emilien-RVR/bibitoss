-- La base ne contient que du texte illisible : tout est chiffré sur les téléphones avant de partir.
-- Rien n'est accessible directement : les tables sont dans un schéma fermé, seules les fonctions ci-dessous répondent,
-- et elles exigent le jeton de la maison (tiré de la clé, 256 bits). La base n'en garde que l'empreinte.
create schema if not exists prive;
revoke all on schema prive from public, anon, authenticated;

create table prive.maisons(
  id bigint generated always as identity primary key,
  jeton bytea not null unique,
  canal text not null check(length(canal) between 20 and 80),
  n bigint not null default 0,
  plancher bigint not null default 0,
  creee timestamptz not null default now(),
  vue timestamptz not null default now());
create table prive.fiches(
  maison bigint not null references prive.maisons(id) on delete cascade,
  i text not null check(length(i) between 16 and 64),
  c text check(length(c)<=900000),
  n bigint not null,
  maj timestamptz not null default now(),
  primary key(maison,i));
create index fiches_n on prive.fiches(maison,n);
create table prive.anciens(
  jeton bytea primary key,
  maison bigint not null references prive.maisons(id) on delete cascade,
  quand timestamptz not null default now());
create index anciens_maison on prive.anciens(maison);
create table prive.liens(
  id text primary key check(length(id) between 20 and 80),
  maison bigint not null references prive.maisons(id) on delete cascade,
  c text not null check(length(c)<=2000),
  fin timestamptz not null);
create index liens_maison on prive.liens(maison);
create table prive.baux(
  maison bigint not null references prive.maisons(id) on delete cascade,
  i text not null check(length(i) between 16 and 64),
  qui text not null check(length(qui)<=80),
  fin timestamptz not null,
  primary key(maison,i));
create table prive.ouvertures(code bytea primary key, reste int not null, fin timestamptz not null);
create table prive.technique(
  maison bigint not null references prive.maisons(id) on delete cascade,
  t text not null check(t in('soucis','mesures')),
  id text not null check(length(id)<=80),
  v jsonb not null,
  maj timestamptz not null default now(),
  primary key(maison,t,id));

alter table prive.maisons enable row level security;
alter table prive.fiches enable row level security;
alter table prive.anciens enable row level security;
alter table prive.liens enable row level security;
alter table prive.baux enable row level security;
alter table prive.ouvertures enable row level security;
alter table prive.technique enable row level security;
revoke all on all tables in schema prive from public, anon, authenticated;

create function prive.empreinte(t text) returns bytea language sql immutable set search_path='' as
$$ select pg_catalog.sha256(pg_catalog.convert_to(t,'UTF8')) $$;

-- la maison de ce jeton, ou un refus net : « change » si la clé a été changée, « refus » sinon
create function prive.entre(p_jeton text) returns bigint language plpgsql stable set search_path='' as $$
declare m bigint;
begin
  select id into m from prive.maisons where jeton=prive.empreinte(p_jeton);
  if m is not null then return m; end if;
  if exists(select 1 from prive.anciens where jeton=prive.empreinte(p_jeton)) then
    raise sqlstate 'PT403' using message='change'; end if;
  raise sqlstate 'PT403' using message='refus';
end $$;

create function public.ouvrir(p_code text,p_jeton text,p_canal text) returns jsonb language plpgsql security definer set search_path='' as $$
begin
  if length(coalesce(p_jeton,''))<40 then raise sqlstate 'PT400' using message='jeton'; end if;
  update prive.ouvertures set reste=reste-1 where code=prive.empreinte(p_code) and reste>0 and fin>now();
  if not found then raise sqlstate 'PT403' using message='code'; end if;
  insert into prive.maisons(jeton,canal) values(prive.empreinte(p_jeton),p_canal);
  return jsonb_build_object('n',0);
end $$;

create function public.lire(p_jeton text,p_depuis bigint) returns jsonb language plpgsql stable security definer set search_path='' as $$
declare m bigint:=prive.entre(p_jeton); r jsonb;
begin
  select jsonb_build_object('n',h.n,'tout',p_depuis<h.plancher,'l',coalesce((
    select jsonb_agg(jsonb_build_array(f.i,f.c,f.n) order by f.n,f.i) from prive.fiches f
    where f.maison=h.id and case when p_depuis<h.plancher or p_depuis<=0 then f.c is not null else f.n>p_depuis end),'[]'::jsonb))
  into r from prive.maisons h where h.id=m;
  return r;
end $$;

-- p_ops : [{i, c (nul = effacer), b (facultatif : numéro attendu, 0 = ne doit pas exister)}…]. Tout passe, ou rien.
create function public.ecrire(p_jeton text,p_ops jsonb) returns jsonb language plpgsql security definer set search_path='' as $$
declare m bigint:=prive.entre(p_jeton); v_n bigint; v_canal text; o jsonb; cur bigint; bas bigint;
begin
  if jsonb_typeof(p_ops)<>'array' or jsonb_array_length(p_ops) not between 1 and 200 then raise sqlstate 'PT400' using message='ops'; end if;
  update prive.maisons set n=n+1,vue=now() where id=m and jeton=prive.empreinte(p_jeton) returning n,canal into v_n,v_canal;
  if v_n is null then raise sqlstate 'PT403' using message='change'; end if; -- la clé vient d'être changée ailleurs
  for o in select * from jsonb_array_elements(p_ops) loop
    if o ? 'b' then
      cur:=null;
      select f.n into cur from prive.fiches f where f.maison=m and f.i=o->>'i' and f.c is not null;
      if coalesce(cur,0)<>(o->>'b')::bigint then raise sqlstate 'PT409' using message='conflit'; end if;
    end if;
    insert into prive.fiches(maison,i,c,n) values(m,o->>'i',o->>'c',v_n)
    on conflict(maison,i) do update set c=excluded.c,n=excluded.n,maj=now();
  end loop;
  if v_n%100=0 then -- les vieilles traces d'effacement
    with d as(delete from prive.fiches where maison=m and c is null and maj<now()-interval '60 days' returning n) select max(n) into bas from d;
    if bas is not null then update prive.maisons set plancher=greatest(plancher,bas) where id=m; end if;
  end if;
  begin perform realtime.send(jsonb_build_object('n',v_n),'m',v_canal,false); exception when others then null; end;
  return jsonb_build_object('n',v_n);
end $$;

create function public.bail(p_jeton text,p_i text,p_qui text,p_ms int) returns boolean language plpgsql security definer set search_path='' as $$
declare m bigint:=prive.entre(p_jeton);
begin
  insert into prive.baux(maison,i,qui,fin) values(m,p_i,p_qui,now()+least(greatest(p_ms,0),3600000)*interval '1 millisecond')
  on conflict(maison,i) do update set qui=excluded.qui,fin=excluded.fin where prive.baux.fin<now() or prive.baux.qui=excluded.qui;
  return found;
end $$;

-- relier un téléphone : la clé, enfermée dans une autre clé que seul le code à scanner contient ; 10 minutes, une seule fois
create function public.lien_poser(p_jeton text,p_id text,p_c text) returns void language plpgsql security definer set search_path='' as $$
declare m bigint:=prive.entre(p_jeton);
begin
  delete from prive.liens where fin<now() or maison=m;
  insert into prive.liens(id,maison,c,fin) values(p_id,m,p_c,now()+interval '10 minutes');
end $$;
create function public.lien_attend(p_jeton text,p_id text) returns boolean language plpgsql stable security definer set search_path='' as $$
declare m bigint:=prive.entre(p_jeton);
begin return exists(select 1 from prive.liens where id=p_id and maison=m); end $$;
create function public.lien_prendre(p_id text) returns text language plpgsql security definer set search_path='' as $$
declare r text;
begin
  delete from prive.liens where id=p_id and fin>now() returning c into r;
  if r is null then raise sqlstate 'PT404' using message='lien'; end if;
  return r;
end $$;

-- changer la clé : tout est remplacé d'un coup par la version rechiffrée ; l'ancien jeton ne marche plus
create function public.changer(p_jeton text,p_nouveau text,p_canal text,p_n bigint,p_l jsonb) returns jsonb language plpgsql security definer set search_path='' as $$
declare m bigint:=prive.entre(p_jeton); v_n bigint; v_canal text;
begin
  if length(coalesce(p_nouveau,''))<40 then raise sqlstate 'PT400' using message='jeton'; end if;
  select n,canal into v_n,v_canal from prive.maisons where id=m and jeton=prive.empreinte(p_jeton) for update;
  if v_n is null then raise sqlstate 'PT403' using message='change'; end if;
  if v_n<>p_n then raise sqlstate 'PT409' using message='conflit'; end if;
  if jsonb_array_length(p_l)<>(select count(*) from prive.fiches where maison=m and c is not null) then raise sqlstate 'PT409' using message='compte'; end if;
  delete from prive.fiches where maison=m;
  insert into prive.fiches(maison,i,c,n) select m,x->>0,x->>1,v_n+1 from jsonb_array_elements(p_l) x;
  delete from prive.liens where maison=m; delete from prive.baux where maison=m;
  insert into prive.anciens(jeton,maison) select jeton,id from prive.maisons where id=m;
  update prive.maisons set jeton=prive.empreinte(p_nouveau),canal=p_canal,n=v_n+1,plancher=v_n+1 where id=m;
  begin perform realtime.send(jsonb_build_object('n',v_n+1),'m',v_canal,false); exception when others then null; end;
  return jsonb_build_object('n',v_n+1);
end $$;

-- seule chose lisible : un message d'erreur, le modèle du téléphone, la vitesse
create function public.technique(p_jeton text,p_t text,p_id text,p_v jsonb) returns void language plpgsql security definer set search_path='' as $$
declare m bigint:=prive.entre(p_jeton);
begin
  if length(p_v::text)>3000 then raise sqlstate 'PT400' using message='trop long'; end if;
  delete from prive.technique where maison=m and maj<now()-interval '90 days';
  if (select count(*) from prive.technique where maison=m)>=300 then return; end if;
  insert into prive.technique(maison,t,id,v) values(m,p_t,p_id,p_v) on conflict(maison,t,id) do update set v=excluded.v,maj=now();
end $$;

create function public.veille() returns boolean language sql stable security definer set search_path='' as $$ select exists(select 1 from prive.maisons) is not null $$;

revoke execute on all functions in schema prive from public, anon, authenticated;
revoke execute on function public.ouvrir(text,text,text),public.lire(text,bigint),public.ecrire(text,jsonb),public.bail(text,text,text,int),public.lien_poser(text,text,text),public.lien_attend(text,text),public.lien_prendre(text),public.changer(text,text,text,bigint,jsonb),public.technique(text,text,text,jsonb),public.veille() from public, authenticated;
grant execute on function public.ouvrir(text,text,text),public.lire(text,bigint),public.ecrire(text,jsonb),public.bail(text,text,text,int),public.lien_poser(text,text,text),public.lien_attend(text,text),public.lien_prendre(text),public.changer(text,text,text,bigint,jsonb),public.technique(text,text,text,jsonb),public.veille() to anon;
-- une copie de tout, chiffrée elle aussi, chaque semaine ; on garde les cinq dernières
create table prive.copies(id bigint generated always as identity primary key,maison bigint not null references prive.maisons(id) on delete cascade,quand timestamptz not null default now(),n bigint not null,l jsonb not null);
create index copies_maison on prive.copies(maison,quand);
alter table prive.copies enable row level security;
revoke all on prive.copies from public, anon, authenticated;
create function prive.copier() returns void language plpgsql set search_path='' as $$
begin
  insert into prive.copies(maison,n,l)
  select h.id,h.n,(select jsonb_agg(jsonb_build_array(f.i,f.c)) from prive.fiches f where f.maison=h.id and f.c is not null)
  from prive.maisons h where exists(select 1 from prive.fiches f where f.maison=h.id and f.c is not null)
    and not exists(select 1 from prive.copies c where c.maison=h.id and (c.n=h.n or c.quand>now()-interval '6 days'));
  delete from prive.copies c where c.id in(select id from(select id,row_number() over(partition by maison order by quand desc) r from prive.copies) x where r>5);
end $$;
revoke execute on function prive.copier() from public, anon, authenticated;
-- après un changement de clé, les anciennes copies ne servent plus et l'ancienne clé ne doit plus rien ouvrir
create function prive.oublier() returns trigger language plpgsql set search_path='' as $$ begin delete from prive.copies where maison=new.id; return new; end $$;
revoke execute on function prive.oublier() from public, anon, authenticated;
create trigger cle_changee after update of jeton on prive.maisons for each row when (old.jeton is distinct from new.jeton) execute function prive.oublier();
create or replace function public.veille() returns boolean language plpgsql security definer set search_path='' as $$ begin perform prive.copier(); return true; end $$;
-- notifications : l'adresse de chaque téléphone chez Google (Android) ou Apple. Le contenu est chiffré deux fois :
-- par la clé de la maison, puis pour le téléphone. La base ne sait pas de quoi parle une notification.
create table prive.abonnes(
  maison bigint not null references prive.maisons(id) on delete cascade,
  app text not null check(length(app) between 4 and 40),
  sub jsonb not null check(length(sub::text)<=1500),
  maj timestamptz not null default now(),
  primary key(maison,app));
create table prive.avis_jour(maison bigint not null references prive.maisons(id) on delete cascade,jour date not null,n int not null default 0,primary key(maison,jour));
create table prive.avis_cle(un boolean primary key default true check(un),pub text not null,priv jsonb not null);
alter table prive.abonnes enable row level security;
alter table prive.avis_jour enable row level security;
alter table prive.avis_cle enable row level security;
revoke all on prive.abonnes,prive.avis_jour,prive.avis_cle from public, anon, authenticated;

create function public.abonner(p_jeton text,p_app text,p_sub jsonb) returns void language plpgsql security definer set search_path='' as $$
declare m bigint:=prive.entre(p_jeton);
begin
  if p_sub is null or jsonb_typeof(p_sub)='null' then delete from prive.abonnes where maison=m and app=p_app; return; end if;
  if (select count(*) from prive.abonnes where maison=m and app<>p_app)>=10 then raise sqlstate 'PT400' using message='trop'; end if;
  delete from prive.abonnes where sub->>'endpoint'=p_sub->>'endpoint' and app<>p_app;
  insert into prive.abonnes(maison,app,sub) values(m,p_app,p_sub) on conflict(maison,app) do update set sub=excluded.sub,maj=now();
end $$;

-- réservées à la fonction d'envoi
create function public.avis_prendre(p_jeton text,p_apps text[]) returns jsonb language plpgsql security definer set search_path='' as $$
declare m bigint:=prive.entre(p_jeton); k int;
begin
  insert into prive.avis_jour(maison,jour,n) values(m,current_date,1) on conflict(maison,jour) do update set n=prive.avis_jour.n+1 returning n into k;
  delete from prive.avis_jour where maison=m and jour<current_date-7;
  if k>80 then return '[]'::jsonb; end if;
  return coalesce((select jsonb_agg(sub) from prive.abonnes where maison=m and app=any(p_apps)),'[]'::jsonb);
end $$;
create function public.avis_perdu(p_endpoint text) returns void language sql security definer set search_path='' as $$ delete from prive.abonnes where sub->>'endpoint'=p_endpoint $$;
create function public.avis_cles(p_pub text,p_priv jsonb) returns jsonb language plpgsql security definer set search_path='' as $$
begin
  if p_pub is not null then insert into prive.avis_cle(pub,priv) values(p_pub,p_priv) on conflict do nothing; end if;
  return (select jsonb_build_object('pub',pub,'priv',priv) from prive.avis_cle);
end $$;
revoke execute on function public.abonner(text,text,jsonb),public.avis_prendre(text,text[]),public.avis_perdu(text),public.avis_cles(text,jsonb) from public, anon, authenticated;
grant execute on function public.abonner(text,text,jsonb) to anon;
grant execute on function public.avis_prendre(text,text[]),public.avis_perdu(text),public.avis_cles(text,jsonb) to service_role;

-- clé changée : l'ancien téléphone ne reçoit plus rien, les autres se réinscrivent tout seuls
create or replace function prive.oublier() returns trigger language plpgsql set search_path='' as $$ begin delete from prive.copies where maison=new.id; delete from prive.abonnes where maison=new.id; return new; end $$;
