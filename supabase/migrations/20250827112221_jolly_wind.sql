/*
  # Moderator System Implementation

  1. New Tables
    - `moderator_users` - Store moderator accounts with limited permissions
    - `pending_stories` - Stories awaiting approval from admin
    - `pending_authors` - Authors awaiting approval from admin  
    - `pending_story_parts` - Story parts awaiting approval from admin
    - `pending_story_categories` - Categories for pending stories
    - `audit_logs` - Track all admin/moderator actions

  2. Security
    - Enable RLS on all new tables
    - Add policies for admin and moderator access
    - Restrict moderator permissions appropriately

  3. Functions
    - Functions to handle approval workflows
    - Functions to manage moderator accounts
    - Audit logging functions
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
  created_by uuid NOT NULL,
  created_by_type text NOT NULL CHECK (created_by_type IN ('admin', 'moderator')),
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
  created_by uuid NOT NULL,
  created_by_type text NOT NULL CHECK (created_by_type IN ('admin', 'moderator')),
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
  story_id uuid,
  story_type text CHECK (story_type IN ('live', 'pending')),
  part_number integer NOT NULL,
  title text NOT NULL,
  content text NOT NULL,
  created_by uuid NOT NULL,
  created_by_type text NOT NULL CHECK (created_by_type IN ('admin', 'moderator')),
  status text DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
  rejection_reason text,
  approved_by uuid REFERENCES admin_users(id) ON DELETE SET NULL,
  approved_at timestamptz,
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now()
);

-- Create pending_story_categories table
CREATE TABLE IF NOT EXISTS pending_story_categories (
  pending_story_id uuid NOT NULL REFERENCES pending_stories(id) ON DELETE CASCADE,
  category_id uuid NOT NULL REFERENCES categories(id) ON DELETE CASCADE,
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
  USING (EXISTS (
    SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid()
  ));

CREATE POLICY "Moderators can view themselves"
  ON moderator_users
  FOR SELECT
  TO authenticated
  USING (
    id = auth.uid() OR 
    EXISTS (SELECT 1 FROM admin_users WHERE admin_users.id = auth.uid())
  );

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

-- Function to add moderator user
CREATE OR REPLACE FUNCTION add_moderator_user(
  p_email text,
  p_password text,
  p_display_name text,
  p_created_by uuid
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  new_user_id uuid;
  password_hash text;
BEGIN
  -- Check if caller is admin
  IF NOT EXISTS (SELECT 1 FROM admin_users WHERE id = auth.uid()) THEN
    RAISE EXCEPTION 'Only admins can create moderators';
  END IF;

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
    raw_app_meta_data,
    raw_user_meta_data,
    is_super_admin,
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
    '{"provider": "email", "providers": ["email"]}',
    '{}',
    false,
    '',
    '',
    '',
    ''
  )
  RETURNING id INTO new_user_id;

  -- Create moderator record
  INSERT INTO moderator_users (
    id,
    email,
    password_hash,
    display_name,
    created_by
  ) VALUES (
    new_user_id,
    p_email,
    crypt(p_password, gen_salt('bf')),
    p_display_name,
    p_created_by
  );

  -- Log the action
  INSERT INTO audit_logs (
    user_id,
    user_type,
    user_email,
    action,
    resource_type,
    resource_id,
    new_data
  ) VALUES (
    auth.uid(),
    'admin',
    (SELECT email FROM admin_users WHERE id = auth.uid()),
    'CREATE',
    'moderator',
    new_user_id,
    jsonb_build_object('email', p_email, 'display_name', p_display_name)
  );

  RETURN new_user_id;
END;
$$;

-- Function to approve pending story
CREATE OR REPLACE FUNCTION approve_pending_story(
  p_pending_story_id uuid,
  p_approved_by uuid
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  pending_story_record pending_stories%ROWTYPE;
  new_story_id uuid;
  part_record record;
  category_record record;
BEGIN
  -- Check if caller is admin
  IF NOT EXISTS (SELECT 1 FROM admin_users WHERE id = auth.uid()) THEN
    RAISE EXCEPTION 'Only admins can approve stories';
  END IF;

  -- Get pending story
  SELECT * INTO pending_story_record
  FROM pending_stories
  WHERE id = p_pending_story_id AND status = 'pending';

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Pending story not found or already processed';
  END IF;

  -- Create live story
  INSERT INTO stories (
    title,
    slug,
    author_id,
    cover_image,
    is_featured
  ) VALUES (
    pending_story_record.title,
    pending_story_record.slug,
    pending_story_record.author_id,
    pending_story_record.cover_image,
    pending_story_record.is_featured
  )
  RETURNING id INTO new_story_id;

  -- Copy story parts
  FOR part_record IN 
    SELECT * FROM pending_story_parts 
    WHERE story_id = p_pending_story_id AND story_type = 'pending'
    ORDER BY part_number
  LOOP
    INSERT INTO story_parts (
      story_id,
      part_number,
      title,
      content
    ) VALUES (
      new_story_id,
      part_record.part_number,
      part_record.title,
      part_record.content
    );
  END LOOP;

  -- Copy categories
  FOR category_record IN
    SELECT category_id FROM pending_story_categories
    WHERE pending_story_id = p_pending_story_id
  LOOP
    INSERT INTO story_categories (story_id, category_id)
    VALUES (new_story_id, category_record.category_id);
  END LOOP;

  -- Update pending story status
  UPDATE pending_stories
  SET status = 'approved', approved_by = p_approved_by, approved_at = now()
  WHERE id = p_pending_story_id;

  -- Log the action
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
    auth.uid(),
    'admin',
    (SELECT email FROM admin_users WHERE id = auth.uid()),
    'APPROVE',
    'story',
    new_story_id,
    to_jsonb(pending_story_record),
    jsonb_build_object('approved_story_id', new_story_id)
  );

  RETURN new_story_id;
END;
$$;

-- Function to approve pending author
CREATE OR REPLACE FUNCTION approve_pending_author(
  p_pending_author_id uuid,
  p_approved_by uuid
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  pending_author_record pending_authors%ROWTYPE;
  new_author_id uuid;
BEGIN
  -- Check if caller is admin
  IF NOT EXISTS (SELECT 1 FROM admin_users WHERE id = auth.uid()) THEN
    RAISE EXCEPTION 'Only admins can approve authors';
  END IF;

  -- Get pending author
  SELECT * INTO pending_author_record
  FROM pending_authors
  WHERE id = p_pending_author_id AND status = 'pending';

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Pending author not found or already processed';
  END IF;

  -- Create live author
  INSERT INTO authors (
    username,
    display_name,
    bio,
    avatar,
    facebook_url,
    youtube_url
  ) VALUES (
    pending_author_record.username,
    pending_author_record.display_name,
    pending_author_record.bio,
    pending_author_record.avatar,
    pending_author_record.facebook_url,
    pending_author_record.youtube_url
  )
  RETURNING id INTO new_author_id;

  -- Update pending author status
  UPDATE pending_authors
  SET status = 'approved', approved_by = p_approved_by, approved_at = now()
  WHERE id = p_pending_author_id;

  -- Log the action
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
    auth.uid(),
    'admin',
    (SELECT email FROM admin_users WHERE id = auth.uid()),
    'APPROVE',
    'author',
    new_author_id,
    to_jsonb(pending_author_record),
    jsonb_build_object('approved_author_id', new_author_id)
  );

  RETURN new_author_id;
END;
$$;

-- Function to reject pending item
CREATE OR REPLACE FUNCTION reject_pending_item(
  p_table_name text,
  p_item_id uuid,
  p_rejection_reason text,
  p_rejected_by uuid
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  -- Check if caller is admin
  IF NOT EXISTS (SELECT 1 FROM admin_users WHERE id = auth.uid()) THEN
    RAISE EXCEPTION 'Only admins can reject items';
  END IF;

  -- Update the appropriate table
  IF p_table_name = 'pending_stories' THEN
    UPDATE pending_stories
    SET status = 'rejected', rejection_reason = p_rejection_reason
    WHERE id = p_item_id;
  ELSIF p_table_name = 'pending_authors' THEN
    UPDATE pending_authors
    SET status = 'rejected', rejection_reason = p_rejection_reason
    WHERE id = p_item_id;
  ELSIF p_table_name = 'pending_story_parts' THEN
    UPDATE pending_story_parts
    SET status = 'rejected', rejection_reason = p_rejection_reason
    WHERE id = p_item_id;
  ELSE
    RAISE EXCEPTION 'Invalid table name';
  END IF;

  -- Log the action
  INSERT INTO audit_logs (
    user_id,
    user_type,
    user_email,
    action,
    resource_type,
    resource_id,
    new_data
  ) VALUES (
    auth.uid(),
    'admin',
    (SELECT email FROM admin_users WHERE id = auth.uid()),
    'REJECT',
    p_table_name,
    p_item_id,
    jsonb_build_object('rejection_reason', p_rejection_reason)
  );
END;
$$;