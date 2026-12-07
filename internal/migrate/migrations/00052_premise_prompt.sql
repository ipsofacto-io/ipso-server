-- +goose Up
-- Prompt premise probes (IPSO-161, ADR-0179). A premise with probe.kind prompt names a document of prose, and the
-- server asks a model whether it still supports the premise statement. The evaluation of such a probe keeps the
-- digest of the body, the quote the answer rests on, the model and the prompt version. It never keeps the body or
-- the text taken from it. Rows that exist are JSON probes. CHECK passes on NULL, so each branch names the columns
-- that must be set.

ALTER TABLE registry.premise_evaluation
    ADD COLUMN kind           text NOT NULL DEFAULT 'json',
    ADD COLUMN quote          text,
    ADD COLUMN model_id       text,
    ADD COLUMN prompt_version text,
    ALTER COLUMN pointer DROP NOT NULL,
    ALTER COLUMN expected DROP NOT NULL,
    DROP CONSTRAINT premise_evaluation_pointer,
    DROP CONSTRAINT premise_evaluation_json_size,
    ADD CONSTRAINT premise_evaluation_kind CHECK (kind IN ('json', 'prompt')),
    ADD CONSTRAINT premise_evaluation_pointer CHECK (
        (kind = 'json' AND pointer IS NOT NULL AND pointer ~ '^(/([^/~]|~[01])*)*$')
        OR (kind = 'prompt' AND pointer IS NULL)),
    ADD CONSTRAINT premise_evaluation_json_size CHECK (
        (kind = 'json'
            AND expected IS NOT NULL
            AND octet_length(expected::text) <= 1024
            AND (
                (result = 'error' AND (observed IS NULL OR octet_length(observed::text) <= 1024))
                OR (result IN ('pass', 'fail')
                    AND observed IS NOT NULL
                    AND octet_length(observed::text) <= 1024)))
        OR (kind = 'prompt' AND expected IS NULL AND observed IS NULL)),
    -- A prompt pass or fail rests on a quote of at most 512 bytes and says which model and prompt gave it. An error
    -- holds no quote, and names the model and the prompt when a model answered.
    ADD CONSTRAINT premise_evaluation_quote CHECK (
        (kind = 'json' AND quote IS NULL AND model_id IS NULL AND prompt_version IS NULL)
        OR (kind = 'prompt' AND result = 'error' AND quote IS NULL)
        OR (kind = 'prompt' AND result IN ('pass', 'fail')
            AND quote IS NOT NULL AND octet_length(quote) BETWEEN 1 AND 512
            AND model_id IS NOT NULL AND prompt_version IS NOT NULL)),
    ADD CONSTRAINT premise_evaluation_model CHECK (
        (model_id IS NULL OR octet_length(model_id) BETWEEN 1 AND 200)
        AND (prompt_version IS NULL OR octet_length(prompt_version) BETWEEN 1 AND 64));
