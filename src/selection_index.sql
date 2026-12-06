CREATE INDEX IF NOT EXISTS selected_by_shape ON selected_groups(shape);
CREATE INDEX IF NOT EXISTS selected_by_time ON selected_groups(observed);
CREATE TRIGGER IF NOT EXISTS selected_add AFTER INSERT ON selected_groups BEGIN
    UPDATE shapes SET n=n+1 WHERE id=NEW.shape;
END;
CREATE TRIGGER IF NOT EXISTS selected_remove AFTER DELETE ON selected_groups BEGIN
    UPDATE shapes SET n=n-1 WHERE id=OLD.shape;
END;
