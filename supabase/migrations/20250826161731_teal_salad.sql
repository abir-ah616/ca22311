/*
  # Add Social Fields and Update Featured Limits

  1. Database Changes
    - Add social media fields to authors table (facebook_url, youtube_url)
    - Update featured story limit trigger to 6
    - Update featured author limit trigger to 8

  2. Security
    - Maintain existing RLS policies
    - Add validation for social URLs
*/

-- Add social media fields to authors table
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_name = 'authors' AND column_name = 'facebook_url'
  ) THEN
    ALTER TABLE authors ADD COLUMN facebook_url text;
  END IF;
  
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_name = 'authors' AND column_name = 'youtube_url'
  ) THEN
    ALTER TABLE authors ADD COLUMN youtube_url text;
  END IF;
END $$;

-- Update featured stories limit function to 6
CREATE OR REPLACE FUNCTION check_featured_stories_limit()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW.is_featured = true THEN
    -- Check if we already have 6 featured stories (excluding current one if updating)
    IF (
      SELECT COUNT(*) 
      FROM stories 
      WHERE is_featured = true 
      AND (TG_OP = 'INSERT' OR id != NEW.id)
    ) >= 6 THEN
      RAISE EXCEPTION 'Cannot have more than 6 featured stories';
    END IF;
  END IF;
  
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Update featured authors limit function to 8
CREATE OR REPLACE FUNCTION check_featured_authors_limit()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW.is_featured = true THEN
    -- Check if we already have 8 featured authors (excluding current one if updating)
    IF (
      SELECT COUNT(*) 
      FROM authors 
      WHERE is_featured = true 
      AND (TG_OP = 'INSERT' OR id != NEW.id)
    ) >= 8 THEN
      RAISE EXCEPTION 'Cannot have more than 8 featured authors';
    END IF;
  END IF;
  
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Add URL validation function
CREATE OR REPLACE FUNCTION validate_social_urls()
RETURNS TRIGGER AS $$
BEGIN
  -- Validate Facebook URL
  IF NEW.facebook_url IS NOT NULL AND NEW.facebook_url != '' THEN
    IF NOT (NEW.facebook_url ~* '^https?://(www\.)?(facebook\.com|fb\.com)/.*') THEN
      RAISE EXCEPTION 'Invalid Facebook URL format';
    END IF;
  END IF;
  
  -- Validate YouTube URL
  IF NEW.youtube_url IS NOT NULL AND NEW.youtube_url != '' THEN
    IF NOT (NEW.youtube_url ~* '^https?://(www\.)?(youtube\.com|youtu\.be)/.*') THEN
      RAISE EXCEPTION 'Invalid YouTube URL format';
    END IF;
  END IF;
  
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Add trigger for URL validation
DROP TRIGGER IF EXISTS validate_author_social_urls ON authors;
CREATE TRIGGER validate_author_social_urls
  BEFORE INSERT OR UPDATE ON authors
  FOR EACH ROW
  EXECUTE FUNCTION validate_social_urls();