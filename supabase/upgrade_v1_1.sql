-- Apply once to the existing V1.0 project; no data deletion.
BEGIN;
ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS auth_user_id uuid;
UPDATE public.profiles p SET auth_user_id=p.id WHERE p.auth_user_id IS NULL AND EXISTS(SELECT 1 FROM auth.users u WHERE u.id=p.id);
ALTER TABLE public.profiles DROP CONSTRAINT IF EXISTS profiles_id_fkey;
ALTER TABLE public.profiles ALTER COLUMN id SET DEFAULT gen_random_uuid();
DO $$ BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='public.profiles'::regclass AND conname='profiles_auth_user_id_fkey') THEN
  ALTER TABLE public.profiles ADD CONSTRAINT profiles_auth_user_id_fkey FOREIGN KEY(auth_user_id) REFERENCES auth.users(id) ON DELETE CASCADE;
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='public.profiles'::regclass AND conname='profiles_login_identity_check') THEN
  ALTER TABLE public.profiles ADD CONSTRAINT profiles_login_identity_check CHECK ((auth_user_id IS NOT NULL AND auth_user_id=id) OR (auth_user_id IS NULL AND role='employee'));
 END IF;
END $$;
-- Directory-only entries can be assigned tasks, but can never authenticate or hold an elevated role.
CREATE OR REPLACE FUNCTION public.my_role() RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path=public AS $$ SELECT role FROM profiles WHERE id=auth.uid() AND auth_user_id=auth.uid() AND active $$;
CREATE OR REPLACE FUNCTION public.my_dept() RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path=public AS $$ SELECT department_id FROM profiles WHERE id=auth.uid() AND auth_user_id=auth.uid() AND active $$;
-- Preserve support for the old UUID linking screen during rollback; prevent identity changes.
CREATE OR REPLACE FUNCTION public.guard_profile_identity() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=public AS $$ BEGIN
 IF TG_OP='INSERT' AND NEW.auth_user_id IS NULL AND EXISTS(SELECT 1 FROM auth.users u WHERE u.id=NEW.id) THEN NEW.auth_user_id=NEW.id; END IF;
 IF TG_OP='UPDATE' AND (NEW.id,NEW.auth_user_id) IS DISTINCT FROM (OLD.id,OLD.auth_user_id) THEN RAISE EXCEPTION 'Profile identity is immutable'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS profile_identity_guard ON public.profiles;
CREATE TRIGGER profile_identity_guard BEFORE INSERT OR UPDATE ON public.profiles FOR EACH ROW EXECUTE FUNCTION public.guard_profile_identity();
REVOKE EXECUTE ON FUNCTION public.guard_profile_identity() FROM PUBLIC,anon,authenticated;
CREATE OR REPLACE FUNCTION public.log_task() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=public AS $$ BEGIN
 INSERT INTO audit(task_id,actor,action,before_data,after_data) VALUES(NEW.id,auth.uid(),TG_OP,CASE WHEN TG_OP='UPDATE' THEN to_jsonb(OLD) ELSE NULL END,to_jsonb(NEW));
 IF TG_OP='INSERT' OR NEW.assignee_id IS DISTINCT FROM OLD.assignee_id OR NEW.department_id IS DISTINCT FROM OLD.department_id THEN
  INSERT INTO notifications(recipient,task_id,message) SELECT DISTINCT p.id,NEW.id,'تكليف جديد: '||NEW.title FROM profiles p WHERE p.active AND p.auth_user_id IS NOT NULL AND (p.id=NEW.assignee_id OR (p.role='manager' AND p.department_id=NEW.department_id));
 END IF;
 IF NEW.status='review' AND (TG_OP='INSERT' OR OLD.status IS DISTINCT FROM NEW.status) THEN
  INSERT INTO notifications(recipient,task_id,message) SELECT p.id,NEW.id,'بانتظار اعتماد الإنجاز: '||NEW.title FROM profiles p WHERE p.active AND p.auth_user_id IS NOT NULL AND p.role IN ('admin','followup');
 END IF;
 RETURN NEW;
END $$;
GRANT SELECT,INSERT ON public.profiles TO service_role;
GRANT SELECT ON public.departments TO service_role;
COMMIT;
