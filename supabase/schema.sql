-- Run once in a NEW Supabase project. Disable public signups in Auth settings.
begin;
create table public.departments(id uuid primary key default gen_random_uuid(), name text not null unique);
create table public.profiles(id uuid primary key references auth.users(id) on delete cascade, name text not null, role text not null default 'employee' check(role in ('admin','recorder','followup','manager','employee','viewer')), department_id uuid references public.departments, active boolean not null default true, check(role not in ('manager','employee') or department_id is not null));
create table public.meetings(id uuid primary key default gen_random_uuid(), title text not null, meeting_date date not null, reference text not null default '', notes text not null default '', created_by uuid not null default auth.uid() references public.profiles, created_at timestamptz not null default now());
create table public.tasks(id uuid primary key default gen_random_uuid(), meeting_id uuid not null references public.meetings, title text not null check(length(trim(title))>0), source_quote text not null default '', department_id uuid not null references public.departments, assignee_id uuid references public.profiles, due_date date, priority text not null default 'normal' check(priority in ('normal','high','urgent')), status text not null default 'new' check(status in ('new','doing','review','closed','blocked')), progress integer not null default 0 check(progress between 0 and 100), note text not null default '', created_by uuid not null default auth.uid() references public.profiles, updated_at timestamptz not null default now());
create table public.audit(id bigint generated always as identity primary key, task_id uuid not null references public.tasks, actor uuid references public.profiles, action text not null, before_data jsonb, after_data jsonb, created_at timestamptz default now());
create table public.notifications(id bigint generated always as identity primary key, recipient uuid not null references public.profiles, task_id uuid not null references public.tasks, message text not null, read_at timestamptz, created_at timestamptz not null default now());
create table public.email_log(task_id uuid references public.tasks, recipient uuid references public.profiles, day date, primary key(task_id,recipient,day));
create index tasks_dept on public.tasks(department_id); create index tasks_assignee on public.tasks(assignee_id); create index tasks_due on public.tasks(due_date); create index tasks_meeting on public.tasks(meeting_id);
create function public.my_role() returns text language sql stable security definer set search_path=public as $$select role from profiles where id=auth.uid() and active$$;
create function public.my_dept() returns uuid language sql stable security definer set search_path=public as $$select department_id from profiles where id=auth.uid() and active$$;
create function public.can_read_task(d uuid,a uuid) returns boolean language sql stable security definer set search_path=public as $$select coalesce(my_role() in ('admin','recorder','followup','viewer') or (my_role()='manager' and d=my_dept()) or (my_role()='employee' and a=auth.uid()),false)$$;
create function public.can_read_meeting(m uuid) returns boolean language sql stable security definer set search_path=public as $$select coalesce(my_role() in ('admin','recorder','followup','viewer') or exists(select 1 from tasks t where t.meeting_id=m and can_read_task(t.department_id,t.assignee_id)),false)$$;
create function public.can_manage() returns boolean language sql stable security definer set search_path=public as $$select coalesce(my_role() in ('admin','recorder','followup'),false)$$;
-- Directory excludes email and is scoped by role. Access is also enforced at DB level.
alter table public.departments enable row level security; alter table public.profiles enable row level security; alter table public.meetings enable row level security; alter table public.tasks enable row level security; alter table public.audit enable row level security; alter table public.notifications enable row level security; alter table public.email_log enable row level security;
create policy dept_read on departments for select to authenticated using(my_role() is not null);
create policy dept_admin on departments for all to authenticated using(my_role()='admin') with check(my_role()='admin');
create policy profile_read on profiles for select to authenticated using(id=auth.uid() or my_role() in ('admin','recorder','followup','viewer') or (my_role()='manager' and department_id=my_dept()));
create policy profile_admin on profiles for update to authenticated using(my_role()='admin') with check(my_role()='admin');
create policy profile_insert on profiles for insert to authenticated with check(my_role()='admin');
create policy meetings_read on meetings for select to authenticated using(can_read_meeting(id));
create policy meetings_insert on meetings for insert to authenticated with check(can_manage() and created_by=auth.uid());
create policy meetings_update on meetings for update to authenticated using(can_manage()) with check(can_manage());
create policy tasks_read on tasks for select to authenticated using(can_read_task(department_id,assignee_id));
create policy tasks_insert on tasks for insert to authenticated with check(can_manage() and created_by=auth.uid());
create policy tasks_update on tasks for update to authenticated using(can_manage() or (my_role()='manager' and department_id=my_dept()) or (my_role()='employee' and assignee_id=auth.uid())) with check(can_manage() or (my_role()='manager' and department_id=my_dept()) or (my_role()='employee' and assignee_id=auth.uid()));
create policy audit_read on audit for select to authenticated using(my_role() in ('admin','recorder','followup','viewer'));
create policy notification_read on notifications for select to authenticated using(recipient=auth.uid() and exists(select 1 from tasks t where t.id=task_id and can_read_task(t.department_id,t.assignee_id)));
-- Only allow marking own notices read via RPC, no general updates.
create function public.mark_read(n bigint) returns void language sql security definer set search_path=public as $$update notifications set read_at=now() where id=n and recipient=auth.uid() and my_role() is not null$$;
create function public.guard_task() returns trigger language plpgsql security definer set search_path=public as $$begin
if new.assignee_id is not null and not exists(select 1 from profiles p where p.id=new.assignee_id and p.department_id=new.department_id and p.active) then raise exception 'Assignee must be active and belong to department'; end if;
if tg_op='UPDATE' then
 if old.status='closed' and coalesce(my_role(),'') not in ('admin','followup') then raise exception 'Only followup/admin can reopen'; end if;
 if new.id<>old.id or new.created_by<>old.created_by then raise exception 'Immutable identity'; end if;
 if my_role() in ('manager','employee') then
 if (new.meeting_id,new.title,new.source_quote,new.department_id,new.assignee_id,new.due_date,new.priority) is distinct from (old.meeting_id,old.title,old.source_quote,old.department_id,old.assignee_id,old.due_date,old.priority) or old.status='closed' or new.status='closed' then raise exception 'Restricted task update'; end if;
 end if;
end if;
if new.status='closed' and coalesce(my_role(),'') not in ('admin','followup') then raise exception 'Only followup/admin can close'; end if;
if new.status in ('review','closed') and new.progress<>100 then raise exception 'Completion requires 100 percent'; end if;
new.updated_at=now(); return new; end$$;
create trigger task_guard before insert or update on tasks for each row execute function guard_task();
create function public.log_task() returns trigger language plpgsql security definer set search_path=public as $$begin
insert into audit(task_id,actor,action,before_data,after_data) values(new.id,auth.uid(),tg_op,case when tg_op='UPDATE' then to_jsonb(old) else null end,to_jsonb(new));
if tg_op='INSERT' or new.assignee_id is distinct from old.assignee_id or new.department_id is distinct from old.department_id then
 insert into notifications(recipient,task_id,message) select distinct p.id,new.id,'تكليف جديد: '||new.title from profiles p where p.active and (p.id=new.assignee_id or (p.role='manager' and p.department_id=new.department_id));
end if;
if new.status='review' and (tg_op='INSERT' or old.status is distinct from new.status) then insert into notifications(recipient,task_id,message) select p.id,new.id,'بانتظار اعتماد الإنجاز: '||new.title from profiles p where p.active and p.role in ('admin','followup'); end if;
return new; end$$;
create trigger task_log after insert or update on tasks for each row execute function log_task();
-- Private document storage. A full meeting attachment is visible to global roles only.
insert into storage.buckets(id,name,public,file_size_limit) values('minutes','minutes',false,10485760);
create policy minutes_read on storage.objects for select to authenticated using(bucket_id='minutes' and my_role() in ('admin','recorder','followup','viewer'));
create policy minutes_upload on storage.objects for insert to authenticated with check(bucket_id='minutes' and can_manage());
-- Meeting notes and full minutes are sensitive; scoped users use task details, not meeting rows.
drop policy meetings_read on meetings;
create policy meetings_read on meetings for select to authenticated using(my_role() in ('admin','recorder','followup','viewer'));
-- Explicit grants and function restrictions.
revoke all on public.departments,public.profiles,public.meetings,public.tasks,public.audit,public.notifications,public.email_log from anon,authenticated;
grant select on departments,profiles,meetings,tasks,audit,notifications to authenticated;
grant insert,update on departments,profiles,meetings,tasks to authenticated;
revoke execute on function public.my_role(),public.my_dept(),public.can_read_task(uuid,uuid),public.can_read_meeting(uuid),public.can_manage(),public.mark_read(bigint),public.guard_task(),public.log_task() from public,anon;
grant execute on function public.my_role(),public.my_dept(),public.can_read_task(uuid,uuid),public.can_read_meeting(uuid),public.can_manage(),public.mark_read(bigint) to authenticated;
-- Service-only mailing list. No access to auth email from the browser.
create function public.due_emails(day_arg date) returns table(task_id uuid,recipient uuid,email text,title text,due_date date) language sql security definer set search_path=public as $$
 select distinct t.id,p.id,u.email::text,t.title,t.due_date from tasks t join profiles p on (p.id=t.assignee_id or (p.role='manager' and p.department_id=t.department_id)) join auth.users u on u.id=p.id where p.active and u.email is not null and t.status not in ('closed','review') and t.due_date<=day_arg+3 and not exists(select 1 from email_log l where l.task_id=t.id and l.recipient=p.id and l.day=day_arg) $$;
grant select,insert on public.email_log to service_role;
revoke execute on function public.due_emails(date) from public,anon,authenticated; grant execute on function public.due_emails(date) to service_role;
commit;
