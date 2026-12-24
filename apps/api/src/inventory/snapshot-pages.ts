/** 0.285 (§292): page sizes of the snapshot reads. Pure constants; the OpenAPI document reads them too. */
export const SNAPSHOT_LIST_PAGE = { defaultLimit: 50, maxLimit: 200 } as const;
export const SNAPSHOT_MEMBER_PAGE = { defaultLimit: 500, maxLimit: 1000 } as const;
