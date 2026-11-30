-- The query index schema (§4.7), record-node 908a4fb's src/query-db/schema.ts as it
-- creates it, so chapter 7 reads the same tables. Every table is a projection of
-- oplog entries and the content payloads they name, but entry_blocks and
-- entry_blocks_verified (the verified entry-block cache) and the trigram track_search
-- index the tracks triggers keep. INSERT OR REPLACE fires no delete trigger, so no
-- writer of tracks, entries or listens may use it.

CREATE TABLE IF NOT EXISTS entries (
    library_address TEXT NOT NULL,
    key TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    op TEXT NOT NULL CHECK (op IN ('PUT', 'DEL')),
    type TEXT NOT NULL CHECK (type IN ('track', 'about')),
    clock_time INTEGER NOT NULL,
    timestamp INTEGER NOT NULL,
    PRIMARY KEY (library_address, key)
  ) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS tracks (
    library_address TEXT NOT NULL,
    track_id TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    content_cid TEXT NOT NULL,
    audio_cid TEXT,
    audio_size_bytes INTEGER,
    title TEXT,
    artist TEXT,
    artists TEXT NOT NULL DEFAULT '[]',
    album TEXT,
    album_artist TEXT,
    remixer TEXT,
    genre TEXT NOT NULL DEFAULT '[]',
    bpm REAL,
    duration_seconds REAL,
    bitrate REAL,
    codec TEXT,
    sample_rate REAL,
    lossless INTEGER,
    artwork TEXT NOT NULL DEFAULT '[]',
    added_at_ms INTEGER NOT NULL,
    -- Every listen of the track id in any listens library, kept by the
    -- listens triggers and set at insert, so the listen_count sort reads an
    -- index instead of counting per row.
    listen_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (library_address, track_id)
  ) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS tracks_by_track_id ON tracks (track_id);

CREATE INDEX IF NOT EXISTS tracks_by_title ON tracks (title COLLATE NOCASE, track_id);

CREATE INDEX IF NOT EXISTS tracks_by_artist ON tracks (artist COLLATE NOCASE, track_id);

CREATE INDEX IF NOT EXISTS tracks_by_album ON tracks (album COLLATE NOCASE, track_id);

CREATE INDEX IF NOT EXISTS tracks_by_bpm ON tracks (bpm, track_id);

CREATE INDEX IF NOT EXISTS tracks_by_duration ON tracks (duration_seconds, track_id);

CREATE INDEX IF NOT EXISTS tracks_by_bitrate ON tracks (bitrate, track_id);

CREATE INDEX IF NOT EXISTS tracks_by_added_at ON tracks (added_at_ms, track_id);

CREATE TABLE IF NOT EXISTS tags (
    library_address TEXT NOT NULL,
    track_id TEXT NOT NULL,
    tag TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    PRIMARY KEY (library_address, track_id, tag)
  ) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS tags_by_library_tag ON tags (library_address, tag, track_id);

CREATE INDEX IF NOT EXISTS tags_by_track_id ON tags (track_id, tag);

CREATE TABLE IF NOT EXISTS resolvers (
    library_address TEXT NOT NULL,
    track_id TEXT NOT NULL,
    extractor TEXT NOT NULL,
    id TEXT NOT NULL,
    fulltitle TEXT,
    thumbnail TEXT,
    artist TEXT,
    alt_title TEXT,
    upload_date TEXT,
    webpage_url TEXT,
    duration_seconds REAL,
    PRIMARY KEY (library_address, track_id, extractor, id)
  ) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS about (
    library_address TEXT NOT NULL,
    about_id TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    name TEXT,
    PRIMARY KEY (library_address, about_id)
  ) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS listens (
    library_address TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    track_id TEXT NOT NULL,
    address TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    client_listen_id TEXT,
    entry_multihash BLOB NOT NULL,
    PRIMARY KEY (library_address, entry_hash)
  ) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS listens_by_track_id ON listens (track_id, timestamp);

CREATE UNIQUE INDEX IF NOT EXISTS listens_by_client_listen_id ON listens (library_address, client_listen_id)
    WHERE client_listen_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS tracks_by_listen_count ON tracks (listen_count, track_id);

CREATE TRIGGER IF NOT EXISTS listens_count_insert AFTER INSERT ON listens BEGIN
    UPDATE tracks SET listen_count = listen_count + 1 WHERE track_id = NEW.track_id;
  END;

CREATE TRIGGER IF NOT EXISTS listens_count_delete AFTER DELETE ON listens BEGIN
    UPDATE tracks SET listen_count = listen_count - 1 WHERE track_id = OLD.track_id;
  END;

CREATE TRIGGER IF NOT EXISTS listens_count_update AFTER UPDATE OF track_id ON listens BEGIN
    UPDATE tracks SET listen_count = listen_count - 1 WHERE track_id = OLD.track_id;
    UPDATE tracks SET listen_count = listen_count + 1 WHERE track_id = NEW.track_id;
  END;

CREATE TABLE IF NOT EXISTS library_heads (
    library_address TEXT PRIMARY KEY,
    heads TEXT NOT NULL,
    pending TEXT NOT NULL
  ) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS entry_blocks (
    library_address TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    bytes BLOB NOT NULL,
    UNIQUE (library_address, entry_hash)
  );

CREATE INDEX IF NOT EXISTS entry_blocks_by_library ON entry_blocks (library_address);

CREATE TABLE IF NOT EXISTS entry_blocks_verified (
    library_address TEXT PRIMARY KEY,
    heads TEXT NOT NULL,
    rules_version INTEGER NOT NULL
  ) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS library_totals (
    library_address TEXT PRIMARY KEY,
    track_count INTEGER NOT NULL DEFAULT 0,
    audio_size_bytes INTEGER NOT NULL DEFAULT 0,
    put_count INTEGER NOT NULL DEFAULT 0
  ) WITHOUT ROWID;

CREATE TRIGGER IF NOT EXISTS tracks_totals_insert AFTER INSERT ON tracks BEGIN
    INSERT INTO library_totals (library_address, track_count, audio_size_bytes) VALUES (NEW.library_address, +(1), +(coalesce(NEW.audio_size_bytes, 0)))
      ON CONFLICT(library_address) DO UPDATE SET track_count = track_count + excluded.track_count, audio_size_bytes = audio_size_bytes + excluded.audio_size_bytes;
  END;

CREATE TRIGGER IF NOT EXISTS tracks_totals_delete AFTER DELETE ON tracks BEGIN
    INSERT INTO library_totals (library_address, track_count, audio_size_bytes) VALUES (OLD.library_address, -(1), -(coalesce(OLD.audio_size_bytes, 0)))
      ON CONFLICT(library_address) DO UPDATE SET track_count = track_count + excluded.track_count, audio_size_bytes = audio_size_bytes + excluded.audio_size_bytes;
  END;

CREATE TRIGGER IF NOT EXISTS tracks_totals_update AFTER UPDATE OF library_address, audio_size_bytes ON tracks BEGIN
    INSERT INTO library_totals (library_address, track_count, audio_size_bytes) VALUES (OLD.library_address, -(1), -(coalesce(OLD.audio_size_bytes, 0)))
      ON CONFLICT(library_address) DO UPDATE SET track_count = track_count + excluded.track_count, audio_size_bytes = audio_size_bytes + excluded.audio_size_bytes;
    INSERT INTO library_totals (library_address, track_count, audio_size_bytes) VALUES (NEW.library_address, +(1), +(coalesce(NEW.audio_size_bytes, 0)))
      ON CONFLICT(library_address) DO UPDATE SET track_count = track_count + excluded.track_count, audio_size_bytes = audio_size_bytes + excluded.audio_size_bytes;
  END;

CREATE TRIGGER IF NOT EXISTS entries_totals_insert AFTER INSERT ON entries BEGIN
    INSERT INTO library_totals (library_address, put_count) VALUES (NEW.library_address, +(NEW.op = 'PUT'))
      ON CONFLICT(library_address) DO UPDATE SET put_count = put_count + excluded.put_count;
  END;

CREATE TRIGGER IF NOT EXISTS entries_totals_delete AFTER DELETE ON entries BEGIN
    INSERT INTO library_totals (library_address, put_count) VALUES (OLD.library_address, -(OLD.op = 'PUT'))
      ON CONFLICT(library_address) DO UPDATE SET put_count = put_count + excluded.put_count;
  END;

CREATE TRIGGER IF NOT EXISTS entries_totals_update AFTER UPDATE OF library_address, op ON entries BEGIN
    INSERT INTO library_totals (library_address, put_count) VALUES (OLD.library_address, -(OLD.op = 'PUT'))
      ON CONFLICT(library_address) DO UPDATE SET put_count = put_count + excluded.put_count;
    INSERT INTO library_totals (library_address, put_count) VALUES (NEW.library_address, +(NEW.op = 'PUT'))
      ON CONFLICT(library_address) DO UPDATE SET put_count = put_count + excluded.put_count;
  END;

CREATE TABLE IF NOT EXISTS track_search_keys (
    id INTEGER PRIMARY KEY,
    library_address TEXT NOT NULL,
    track_id TEXT NOT NULL,
    UNIQUE (library_address, track_id)
  );

CREATE VIRTUAL TABLE IF NOT EXISTS track_search USING fts5(title, artist, album, remixer, tokenize = 'trigram');

CREATE TRIGGER IF NOT EXISTS tracks_search_insert AFTER INSERT ON tracks BEGIN
    INSERT INTO track_search_keys (library_address, track_id) VALUES (NEW.library_address, NEW.track_id);
    INSERT INTO track_search (rowid, title, artist, album, remixer) VALUES ((SELECT id FROM track_search_keys WHERE library_address = NEW.library_address AND track_id = NEW.track_id), NEW.title, NEW.artist, NEW.album, NEW.remixer);
  END;

CREATE TRIGGER IF NOT EXISTS tracks_search_delete AFTER DELETE ON tracks BEGIN
    DELETE FROM track_search WHERE rowid = (SELECT id FROM track_search_keys WHERE library_address = OLD.library_address AND track_id = OLD.track_id);
    DELETE FROM track_search_keys WHERE library_address = OLD.library_address AND track_id = OLD.track_id;
  END;

CREATE TRIGGER IF NOT EXISTS tracks_search_update AFTER UPDATE OF library_address, track_id, title, artist, album, remixer ON tracks BEGIN
    DELETE FROM track_search WHERE rowid = (SELECT id FROM track_search_keys WHERE library_address = OLD.library_address AND track_id = OLD.track_id);
    DELETE FROM track_search_keys WHERE library_address = OLD.library_address AND track_id = OLD.track_id;
    INSERT INTO track_search_keys (library_address, track_id) VALUES (NEW.library_address, NEW.track_id);
    INSERT INTO track_search (rowid, title, artist, album, remixer) VALUES ((SELECT id FROM track_search_keys WHERE library_address = NEW.library_address AND track_id = NEW.track_id), NEW.title, NEW.artist, NEW.album, NEW.remixer);
  END;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  ) WITHOUT ROWID;

