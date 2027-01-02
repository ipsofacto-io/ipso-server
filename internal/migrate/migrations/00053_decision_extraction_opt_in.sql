-- +goose Up
-- The tenant opt-in of decision extraction (IPSO-180, ADR-0222).
--
-- Extraction reads what people wrote in merged pull requests and in tracker tickets and sends it to a model.
-- Until this column existed, the gateway configuration of the operator turned it on for every tenant. The
-- default is false for a new tenant and for every row that is already here, because no tenant has asked for
-- it. A person with the admin role turns it on, and the action log records who did.

ALTER TABLE llm.tenant_policy
    ADD COLUMN allow_decision_extraction boolean NOT NULL DEFAULT false;
