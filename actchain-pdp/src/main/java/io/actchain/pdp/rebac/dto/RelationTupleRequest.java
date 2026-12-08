package io.actchain.pdp.rebac.dto;

import org.jspecify.annotations.NullMarked;

@NullMarked
public record RelationTupleRequest(
        String objectType,
        String objectId,
        String relation,
        String subjectType,
        String subjectId
) {}