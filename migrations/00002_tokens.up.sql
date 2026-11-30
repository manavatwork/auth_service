CREATE TABLE tokens (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_uuid UUID NOT NULL REFERENCES users(uuid) ON DELETE CASCADE,
    refresh_token_hash TEXT NOT NULL UNIQUE
);

CREATE INDEX tokens_user_uuid on tokens(user_uuid);