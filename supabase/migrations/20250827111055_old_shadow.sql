/*
  # Moderator System Implementation

  1. New Tables
    - `moderator_users` - Store moderator user information
    - `pending_stories` - Stories awaiting approval
    - `pending_authors` - Authors awaiting approval
    - `pending_story_parts` - Story parts awaiting approval
    - `audit_logs` - Track all admin/moderator actions

  2. Security
    - Enable RLS on all new tables
    - Add appropriate policies for admin and moderator access

  3. Functions
    - Functions to handle approval workflows
    - Functions to create audit log entries
*/

-- Create moderator_users table
CREATE TABLE IF NOT EXISTS moderator_users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email text UNIQUE NOT NULL,
  password_hash text NOT NULL,
  display_name text NOT NULL,
  created_by uuid REFERENCES admin_users(id) ON DELETE SET NULL,
  is_active boolean DEFAULT true,
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now()
);

-- Create pending_stories table
CREATE TABLE IF NOT EXISTS pending_stories (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title text NOT NULL,
  slug text UNIQUE NOT NULL,
  author_id uuid REFERENCES authors(id) ON DELETE CASCADE,
  cover_image text,
  is_featured boolean DEFAULT false,
  created_by uuid, -- Can be admin or moderator
  created_by_type text CHECK (created_by_type IN ('admin', 'moderator')),
  status text DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
  rejection_reason text,
  approved_by uuid REFERENCES admin_users(id) ON DELETE SET NULL,
  approved_at timestamptz,
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now()
);

-- Create pending_authors table
CREATE TABLE IF NOT EXISTS pending_authors (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username text UNIQUE NOT NULL,
  display_name text NOT NULL,
  bio text,
  avatar text,
  facebook_url text,
  youtube_url text,
  created_by uuid, -- Can be admin or moderator
  created_by_type text CHECK (created_by_type IN ('admin', 'moderator')),
  status text DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
  rejection_reason text,
  approved_by uuid REFERENCES admin_users(id) ON DELETE SET NULL,
  approved_at timestamptz,
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now()
);

-- Create pending_story_parts table
CREATE TABLE IF NOT EXISTS pending_story_parts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  story_id uuid, -- Can reference either stories or pending_stories
  story_type text CHECK (story_type IN ('live', 'pending')),
  part_number integer NOT NULL,
  title text NOT NULL,
  content text NOT NULL,
  created_by uuid, -- Can be admin or moderator
  created_by_type text CHECK (created_by_type IN ('admin', 'moderator')),
  status text DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
  rejection_reason text,
  approved_by uuid REFERENCES admin_users(id) ON DELETE SET NULL,
  approved_at timestamptz,
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now()
);

-- Create pending_story_categories junction table
CREATE TABLE IF NOT EXISTS pending_story_categories (
  pending_story_id uuid REFERENCES pending_stories(id) ON DELETE CASCADE,
  category_id uuid REFERENCES categories(id) ON DELETE CASCADE,
  PRIMARY KEY (pending_story_id, category_id)
);

-- Create audit_logs table
CREATE TABLE IF NOT EXISTS audit_logs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  user_type text NOT NULL CHECK (user_type IN ('admin', 'moderator')),
  user_email text NOT NULL,
  action text NOT NULL,
  resource_type text NOT NULL,
  resource_id uuid,
  old_data jsonb,
  new_data jsonb,
  ip_address inet,
  user_agent text,
  created_at timestamptz DEFAULT now()
);

-- Enable RLS
ALTER TABLE moderator_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE pending_stories ENABLE ROW LEVEL SECURITY;
ALTER TABLE pending_authors ENABLE ROW LEVEL SECURITY;
ALTER TABLE pending_story_parts ENABLE ROW LEVEL SECURITY;
ALTER TABLE pending_story_categories ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;

-- RLS Policies for moderator_users
CREATE POLICY "Admins can manage moderators"
  ON moderator_users
  FOR ALL
  TO authenticated
  USING (EXISTS (SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()));

CREATE POLICY "Moderators can view themselves"
  ON moderator_users
  FOR SELECT
  TO authenticated
  USING (id = auth.uid() OR EXISTS (SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()));

-- RLS Policies for pending_stories
CREATE POLICY "Admins and moderators can manage pending stories"
  ON pending_stories
  FOR ALL
  TO authenticated
  USING (
    EXISTS (SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()) OR
    EXISTS (SELECT 1 FROM moderator_users WHERE moderator_users.id = auth.uid() AND moderator_users.is_active = true)
  );

-- RLS Policies for pending_authors
CREATE POLICY "Admins and moderators can manage pending authors"
  ON pending_authors
  FOR ALL
  TO authenticated
  USING (
    EXISTS (SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()) OR
    EXISTS (SELECT 1 FROM moderator_users WHERE moderator_users.id = auth.uid() AND moderator_users.is_active = true)
  );

-- RLS Policies for pending_story_parts
CREATE POLICY "Admins and moderators can manage pending story parts"
  ON pending_story_parts
  FOR ALL
  TO authenticated
  USING (
    EXISTS (SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()) OR
    EXISTS (SELECT 1 FROM moderator_users WHERE moderator_users.id = auth.uid() AND moderator_users.is_active = true)
  );

-- RLS Policies for pending_story_categories
CREATE POLICY "Admins and moderators can manage pending story categories"
  ON pending_story_categories
  FOR ALL
  TO authenticated
  USING (
    EXISTS (SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()) OR
    EXISTS (SELECT 1 FROM moderator_users WHERE moderator_users.id = auth.uid() AND moderator_users.is_active = true)
  );

-- RLS Policies for audit_logs
CREATE POLICY "Admins and moderators can view audit logs"
  ON audit_logs
  FOR SELECT
  TO authenticated
  USING (
    EXISTS (SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()) OR
    EXISTS (SELECT 1 FROM moderator_users WHERE moderator_users.id = auth.uid() AND moderator_users.is_active = true)
  );

-- Function to create audit log entry
CREATE OR REPLACE FUNCTION create_audit_log(
  p_user_id uuid,
  p_user_type text,
  p_user_email text,
  p_action text,
  p_resource_type text,
  p_resource_id uuid DEFAULT NULL,
  p_old_data jsonb DEFAULT NULL,
  p_new_data jsonb DEFAULT NULL
) RETURNS void AS $$
BEGIN
  INSERT INTO audit_logs (
    user_id,
    user_type,
    user_email,
    action,
    resource_type,
    resource_id,
    old_data,
    new_data
  ) VALUES (
    p_user_id,
    p_user_type,
    p_user_email,
    p_action,
    p_resource_type,
    p_resource_id,
    p_old_data,
    p_new_data
  );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Function to approve pending story
CREATE OR REPLACE FUNCTION approve_pending_story(
  p_pending_story_id uuid,
  p_approved_by uuid
) RETURNS uuid AS $$
DECLARE
  v_story_id uuid;
  v_pending_story pending_stories%ROWTYPE;
  v_category_record RECORD;
BEGIN
  -- Get pending story data
  SELECT * INTO v_pending_story
  FROM pending_stories
  WHERE id = p_pending_story_id AND status = 'pending';

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Pending story not found or already processed';
  END IF;

  -- Create the actual story
  INSERT INTO stories (
    title,
    slug,
    author_id,
    cover_image,
    is_featured
  ) VALUES (
    v_pending_story.title,
    v_pending_story.slug,
    v_pending_story.author_id,
    v_pending_story.cover_image,
    v_pending_story.is_featured
  ) RETURNING id INTO v_story_id;

  -- Copy categories
  FOR v_category_record IN
    SELECT category_id
    FROM pending_story_categories
    WHERE pending_story_id = p_pending_story_id
  LOOP
    INSERT INTO story_categories (story_id, category_id)
    VALUES (v_story_id, v_category_record.category_id);
  END LOOP;

  -- Approve pending story parts for this story
  INSERT INTO story_parts (
    story_id,
    part_number,
    title,
    content
  )
  SELECT
    v_story_id,
    part_number,
    title,
    content
  FROM pending_story_parts
  WHERE story_id = p_pending_story_id
    AND story_type = 'pending'
    AND status = 'pending';

  -- Update pending story status
  UPDATE pending_stories
  SET
    status = 'approved',
    approved_by = p_approved_by,
    approved_at = now(),
    updated_at = now()
  WHERE id = p_pending_story_id;

  -- Update pending story parts status
  UPDATE pending_story_parts
  SET
    status = 'approved',
    approved_by = p_approved_by,
    approved_at = now(),
    updated_at = now()
  WHERE story_id = p_pending_story_id AND story_type = 'pending';

  -- Create audit log
  PERFORM create_audit_log(
    p_approved_by,
    'admin',
    (SELECT email FROM admin_users WHERE id = p_approved_by),
    'approve_story',
    'story',
    v_story_id,
    to_jsonb(v_pending_story),
    jsonb_build_object('approved_story_id', v_story_id)
  );

  RETURN v_story_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Function to approve pending author
CREATE OR REPLACE FUNCTION approve_pending_author(
  p_pending_author_id uuid,
  p_approved_by uuid
) RETURNS uuid AS $$
DECLARE
  v_author_id uuid;
  v_pending_author pending_authors%ROWTYPE;
BEGIN
  -- Get pending author data
  SELECT * INTO v_pending_author
  FROM pending_authors
  WHERE id = p_pending_author_id AND status = 'pending';

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Pending author not found or already processed';
  END IF;

  -- Create the actual author
  INSERT INTO authors (
    username,
    display_name,
    bio,
    avatar,
    facebook_url,
    youtube_url
  ) VALUES (
    v_pending_author.username,
    v_pending_author.display_name,
    v_pending_author.bio,
    v_pending_author.avatar,
    v_pending_author.facebook_url,
    v_pending_author.youtube_url
  ) RETURNING id INTO v_author_id;

  -- Update pending author status
  UPDATE pending_authors
  SET
    status = 'approved',
    approved_by = p_approved_by,
    approved_at = now(),
    updated_at = now()
  WHERE id = p_pending_author_id;

  -- Create audit log
  PERFORM create_audit_log(
    p_approved_by,
    'admin',
    (SELECT email FROM admin_users WHERE id = p_approved_by),
    'approve_author',
    'author',
    v_author_id,
    to_jsonb(v_pending_author),
    jsonb_build_object('approved_author_id', v_author_id)
  );

  RETURN v_author_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Function to reject pending item
CREATE OR REPLACE FUNCTION reject_pending_item(
  p_table_name text,
  p_item_id uuid,
  p_rejection_reason text,
  p_rejected_by uuid
) RETURNS void AS $$
DECLARE
  v_sql text;
BEGIN
  -- Validate table name
  IF p_table_name NOT IN ('pending_stories', 'pending_authors', 'pending_story_parts') THEN
    RAISE EXCEPTION 'Invalid table name';
  END IF;

  -- Build and execute update query
  v_sql := format('
    UPDATE %I
    SET
      status = ''rejected'',
      rejection_reason = $1,
      approved_by = $2,
      approved_at = now(),
      updated_at = now()
    WHERE id = $3 AND status = ''pending''
  ', p_table_name);

  EXECUTE v_sql USING p_rejection_reason, p_rejected_by, p_item_id;

  -- Create audit log
  PERFORM create_audit_log(
    p_rejected_by,
    'admin',
    (SELECT email FROM admin_users WHERE id = p_rejected_by),
    'reject_' || replace(p_table_name, 'pending_', ''),
    replace(p_table_name, 'pending_', ''),
    p_item_id,
    NULL,
    jsonb_build_object('rejection_reason', p_rejection_reason)
  );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Function to add moderator user
CREATE OR REPLACE FUNCTION add_moderator_user(
  p_email text,
  p_password text,
  p_display_name text,
  p_created_by uuid
) RETURNS uuid AS $$
DECLARE
  v_user_id uuid;
  v_moderator_id uuid;
BEGIN
  -- Create auth user
  INSERT INTO auth.users (
    instance_id,
    id,
    aud,
    role,
    email,
    encrypted_password,
    email_confirmed_at,
    created_at,
    updated_at,
    confirmation_token,
    email_change,
    email_change_token_new,
    recovery_token
  ) VALUES (
    '00000000-0000-0000-0000-000000000000',
    gen_random_uuid(),
    'authenticated',
    'authenticated',
    p_email,
    crypt(p_password, gen_salt('bf')),
    now(),
    now(),
    now(),
    '',
    '',
    '',
    ''
  ) RETURNING id INTO v_user_id;

  -- Add to moderator_users table
  INSERT INTO moderator_users (
    id,
    email,
    password_hash,
    display_name,
    created_by
  ) VALUES (
    v_user_id,
    p_email,
    crypt(p_password, gen_salt('bf')),
    p_display_name,
    p_created_by
  ) RETURNING id INTO v_moderator_id;

  -- Create audit log
  PERFORM create_audit_log(
    p_created_by,
    'admin',
    (SELECT email FROM admin_users WHERE id = p_created_by),
    'create_moderator',
    'moderator',
    v_moderator_id,
    NULL,
    jsonb_build_object('email', p_email, 'display_name', p_display_name)
  );

  RETURN v_moderator_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Add updated_at triggers
CREATE TRIGGER update_moderator_users_updated_at
  BEFORE UPDATE ON moderator_users
  FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_pending_stories_updated_at
  BEFORE UPDATE ON pending_stories
  FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_pending_authors_updated_at
  BEFORE UPDATE ON pending_authors
  FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_pending_story_parts_updated_at
  BEFORE UPDATE ON pending_story_parts
  FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();