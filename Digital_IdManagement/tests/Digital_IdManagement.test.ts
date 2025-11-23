import { describe, it, expect, beforeEach } from 'vitest';

// Mock contract state
const mockContract = {
  identities: new Map(),
  principalToIdentity: new Map(),
  personalInfo: new Map(),
  credentials: new Map(),
  claims: new Map(),
  identityClaims: new Map(),
  trustedIssuers: new Map(),
  verificationRequests: new Map(),
  dataAccessGrants: new Map(),
  attestations: new Map(),
  relationships: new Map(),
  reputation: new Map(),
  activityLog: new Map(),
  backupKeys: new Map(),
  counters: {
    identity: 0,
    credential: 0,
    claim: 0,
    verification: 0
  },
  owner: 'SP_OWNER'
};

// Helper functions
function registerIssuer(issuer: string, name: string, issuerType: string) {
  if (mockContract.owner !== 'SP_OWNER') return { err: 200 };
  
  mockContract.trustedIssuers.set(issuer, {
    name,
    issuerType,
    isActive: true,
    reputationScore: 100,
    credentialsIssued: 0
  });
  return { ok: true };
}

function createIdentity(
  owner: string,
  did: string,
  createdAt: number,
  metadataHash: string,
  recoveryAddress?: string
) {
  if (mockContract.principalToIdentity.has(owner)) return { err: 203 };
  
  const identityId = ++mockContract.counters.identity;
  mockContract.identities.set(identityId, {
    owner,
    did,
    createdAt,
    updatedAt: createdAt,
    status: 4, // Pending verification
    verificationLevel: 0,
    metadataHash,
    recoveryAddress,
    isVerified: false
  });
  
  mockContract.principalToIdentity.set(owner, identityId);
  mockContract.reputation.set(identityId, {
    trustScore: 50,
    verificationCount: 0,
    credentialCount: 0,
    attestationCount: 0,
    lastUpdated: createdAt
  });
  
  return { ok: identityId };
}

function addPersonalInfo(
  identityId: number,
  caller: string,
  fullNameHash: string,
  dobHash: string,
  emailHash: string,
  phoneHash: string,
  addressHash: string,
  nationality: string
) {
  const identity = mockContract.identities.get(identityId);
  if (!identity) return { err: 201 };
  if (identity.owner !== caller) return { err: 202 };
  
  mockContract.personalInfo.set(identityId, {
    fullNameHash,
    dobHash,
    emailHash,
    phoneHash,
    addressHash,
    nationality
  });
  
  return { ok: true };
}

function issueCredential(
  identityId: number,
  issuer: string,
  credentialType: number,
  issueDate: number,
  expiryDate: number,
  credentialHash: string
) {
  const identity = mockContract.identities.get(identityId);
  if (!identity) return { err: 201 };
  
  const issuerData = mockContract.trustedIssuers.get(issuer);
  if (!issuerData?.isActive) return { err: 209 };
  if (expiryDate <= issueDate) return { err: 204 };
  
  const credentialId = ++mockContract.counters.credential;
  mockContract.credentials.set(credentialId, {
    identityId,
    credentialType,
    issuer,
    subject: identity.owner,
    issueDate,
    expiryDate,
    credentialHash,
    isRevoked: false
  });
  
  // Update issuer stats
  issuerData.credentialsIssued++;
  
  // Update reputation
  const rep = mockContract.reputation.get(identityId)!;
  rep.credentialCount++;
  rep.trustScore = Math.min(100, rep.trustScore + 5);
  rep.lastUpdated = issueDate;
  
  return { ok: credentialId };
}

function revokeCredential(credentialId: number, revoker: string, revocationDate: number) {
  const credential = mockContract.credentials.get(credentialId);
  if (!credential) return { err: 201 };
  if (credential.issuer !== revoker) return { err: 202 };
  if (credential.isRevoked) return { err: 206 };
  
  credential.isRevoked = true;
  credential.revocationDate = revocationDate;
  
  return { ok: true };
}

function addClaim(
  identityId: number,
  caller: string,
  claimType: string,
  claimValueHash: string,
  issueDate: number,
  isPublic: boolean
) {
  const identity = mockContract.identities.get(identityId);
  if (!identity) return { err: 201 };
  
  const isTrusted = mockContract.trustedIssuers.has(caller);
  const isOwner = identity.owner === caller;
  
  if (!isTrusted && !isOwner) return { err: 202 };
  
  const claimKey = `${identityId}-${claimType}`;
  if (mockContract.identityClaims.has(claimKey)) return { err: 210 };
  
  const claimId = ++mockContract.counters.claim;
  mockContract.claims.set(claimId, {
    identityId,
    claimType,
    claimValueHash,
    issuer: caller,
    issueDate,
    isVerified: isTrusted,
    isPublic
  });
  
  mockContract.identityClaims.set(claimKey, claimId);
  
  return { ok: claimId };
}

function grantDataAccess(
  identityId: number,
  owner: string,
  accessor: string,
  dataType: string,
  grantedAt: number,
  expiresAt: number
) {
  const identity = mockContract.identities.get(identityId);
  if (!identity) return { err: 201 };
  if (identity.owner !== owner) return { err: 202 };
  if (expiresAt <= grantedAt) return { err: 204 };
  
  const key = `${identityId}-${accessor}-${dataType}`;
  mockContract.dataAccessGrants.set(key, {
    grantedAt,
    expiresAt,
    isActive: true
  });
  
  return { ok: true };
}

function revokeDataAccess(
  identityId: number,
  owner: string,
  accessor: string,
  dataType: string
) {
  const identity = mockContract.identities.get(identityId);
  if (!identity) return { err: 201 };
  if (identity.owner !== owner) return { err: 202 };
  
  const key = `${identityId}-${accessor}-${dataType}`;
  const grant = mockContract.dataAccessGrants.get(key);
  if (!grant) return { err: 201 };
  
  grant.isActive = false;
  
  return { ok: true };
}

function addAttestation(
  identityId: number,
  attestor: string,
  attestationType: string,
  attestationDate: number,
  confidenceLevel: number
) {
  const identity = mockContract.identities.get(identityId);
  if (!identity) return { err: 201 };
  
  const issuerData = mockContract.trustedIssuers.get(attestor);
  if (!issuerData?.isActive) return { err: 209 };
  if (confidenceLevel > 100) return { err: 204 };
  
  const key = `${identityId}-${attestor}-${attestationType}`;
  mockContract.attestations.set(key, {
    attestationDate,
    confidenceLevel,
    isValid: true
  });
  
  // Update reputation
  const rep = mockContract.reputation.get(identityId)!;
  rep.attestationCount++;
  rep.trustScore = Math.min(100, rep.trustScore + 3);
  rep.lastUpdated = attestationDate;
  
  return { ok: true };
}

function requestVerification(
  identityId: number,
  owner: string,
  verifier: string,
  requestDate: number,
  verificationType: string
) {
  const identity = mockContract.identities.get(identityId);
  if (!identity) return { err: 201 };
  if (identity.owner !== owner) return { err: 202 };
  
  const verificationId = ++mockContract.counters.verification;
  mockContract.verificationRequests.set(verificationId, {
    identityId,
    verifier,
    requestDate,
    verificationType,
    status: 'pending',
    result: null
  });
  
  return { ok: verificationId };
}

function completeVerification(
  verificationId: number,
  verifier: string,
  completionDate: number,
  result: boolean
) {
  const request = mockContract.verificationRequests.get(verificationId);
  if (!request) return { err: 201 };
  if (request.verifier !== verifier) return { err: 202 };
  
  request.status = 'completed';
  request.completionDate = completionDate;
  request.result = result;
  
  if (result) {
    const identity = mockContract.identities.get(request.identityId)!;
    identity.isVerified = true;
    identity.status = 1; // Active
    identity.verificationLevel++;
    identity.updatedAt = completionDate;
    
    // Update reputation
    const rep = mockContract.reputation.get(request.identityId)!;
    rep.verificationCount++;
    rep.trustScore = Math.min(100, rep.trustScore + 10);
    rep.lastUpdated = completionDate;
  }
  
  return { ok: true };
}

function establishRelationship(
  myAddress: string,
  otherIdentityId: number,
  relationshipType: string,
  establishedDate: number
) {
  const myIdentityId = mockContract.principalToIdentity.get(myAddress);
  if (!myIdentityId) return { err: 201 };
  
  const otherIdentity = mockContract.identities.get(otherIdentityId);
  if (!otherIdentity) return { err: 201 };
  
  const key = `${myIdentityId}-${otherIdentityId}`;
  mockContract.relationships.set(key, {
    relationshipType,
    establishedDate,
    verified: false,
    isActive: true
  });
  
  return { ok: true };
}

function addBackupKey(
  identityId: number,
  owner: string,
  keyHash: string,
  addedDate: number
) {
  const identity = mockContract.identities.get(identityId);
  if (!identity) return { err: 201 };
  if (identity.owner !== owner) return { err: 202 };
  
  const existingKeys = Array.from(mockContract.backupKeys.keys())
    .filter(k => k.startsWith(`${identityId}-`));
  const keyIndex = existingKeys.length + 1;
  
  const key = `${identityId}-${keyIndex}`;
  mockContract.backupKeys.set(key, {
    keyHash,
    addedDate,
    isActive: true
  });
  
  return { ok: keyIndex };
}

function updateIdentityStatus(
  identityId: number,
  caller: string,
  newStatus: number,
  updateTime: number
) {
  const identity = mockContract.identities.get(identityId);
  if (!identity) return { err: 201 };
  if (identity.owner !== caller && caller !== mockContract.owner) return { err: 202 };
  if (newStatus > 4) return { err: 204 };
  
  identity.status = newStatus;
  identity.updatedAt = updateTime;
  
  return { ok: true };
}

function isCredentialValid(credentialId: number, currentTime: number) {
  const credential = mockContract.credentials.get(credentialId);
  if (!credential) return { err: 201 };
  
  const isValid = !credential.isRevoked && currentTime <= credential.expiryDate;
  return { ok: isValid };
}

describe('Digital Identity Management System', () => {
  beforeEach(() => {
    mockContract.identities.clear();
    mockContract.principalToIdentity.clear();
    mockContract.personalInfo.clear();
    mockContract.credentials.clear();
    mockContract.claims.clear();
    mockContract.identityClaims.clear();
    mockContract.trustedIssuers.clear();
    mockContract.verificationRequests.clear();
    mockContract.dataAccessGrants.clear();
    mockContract.attestations.clear();
    mockContract.relationships.clear();
    mockContract.reputation.clear();
    mockContract.activityLog.clear();
    mockContract.backupKeys.clear();
    mockContract.counters = { identity: 0, credential: 0, claim: 0, verification: 0 };
  });

  describe('Issuer Management', () => {
    it('should register a trusted issuer', () => {
      const result = registerIssuer('SP_GOV', 'Government Authority', 'government');
      expect(result.ok).toBe(true);
      expect(mockContract.trustedIssuers.get('SP_GOV')).toBeDefined();
    });

    it('should initialize issuer with reputation score 100', () => {
      registerIssuer('SP_GOV', 'Government Authority', 'government');
      expect(mockContract.trustedIssuers.get('SP_GOV')?.reputationScore).toBe(100);
    });
  });

  describe('Identity Creation', () => {
    it('should create a new digital identity', () => {
      const result = createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123', 'SP_RECOVERY');
      expect(result.ok).toBe(1);
      expect(mockContract.identities.get(1)).toBeDefined();
    });

    it('should initialize identity with pending status', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      expect(mockContract.identities.get(1)?.status).toBe(4);
      expect(mockContract.identities.get(1)?.isVerified).toBe(false);
    });

    it('should initialize reputation score at 50', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      expect(mockContract.reputation.get(1)?.trustScore).toBe(50);
    });

    it('should reject duplicate identity creation', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = createIdentity('SP_USER1', 'did:stacks:user2', 2000, 'meta456');
      expect(result.err).toBe(203);
    });

    it('should map principal to identity', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      expect(mockContract.principalToIdentity.get('SP_USER1')).toBe(1);
    });
  });

  describe('Personal Information', () => {
    it('should add personal information to identity', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = addPersonalInfo(1, 'SP_USER1', 'name123', 'dob456', 'email789', 
        'phone012', 'addr345', 'US');
      expect(result.ok).toBe(true);
      expect(mockContract.personalInfo.get(1)).toBeDefined();
    });

    it('should reject personal info update by non-owner', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = addPersonalInfo(1, 'SP_ATTACKER', 'name123', 'dob456', 'email789',
        'phone012', 'addr345', 'US');
      expect(result.err).toBe(202);
    });
  });

  describe('Verifiable Credentials', () => {
    it('should issue credential by trusted issuer', () => {
      registerIssuer('SP_GOV', 'Government', 'government');
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = issueCredential(1, 'SP_GOV', 1, 2000, 5000, 'cred123');
      expect(result.ok).toBe(1);
      expect(mockContract.credentials.get(1)).toBeDefined();
    });

    it('should reject credential from untrusted issuer', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = issueCredential(1, 'SP_UNTRUSTED', 1, 2000, 5000, 'cred123');
      expect(result.err).toBe(209);
    });

    it('should reject credential with invalid dates', () => {
      registerIssuer('SP_GOV', 'Government', 'government');
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = issueCredential(1, 'SP_GOV', 1, 5000, 2000, 'cred123');
      expect(result.err).toBe(204);
    });

    it('should increase reputation when credential issued', () => {
      registerIssuer('SP_GOV', 'Government', 'government');
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      issueCredential(1, 'SP_GOV', 1, 2000, 5000, 'cred123');
      expect(mockContract.reputation.get(1)?.trustScore).toBe(55);
      expect(mockContract.reputation.get(1)?.credentialCount).toBe(1);
    });

    it('should revoke credential by issuer', () => {
      registerIssuer('SP_GOV', 'Government', 'government');
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      issueCredential(1, 'SP_GOV', 1, 2000, 5000, 'cred123');
      const result = revokeCredential(1, 'SP_GOV', 3000);
      expect(result.ok).toBe(true);
      expect(mockContract.credentials.get(1)?.isRevoked).toBe(true);
    });

    it('should reject revocation by non-issuer', () => {
      registerIssuer('SP_GOV', 'Government', 'government');
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      issueCredential(1, 'SP_GOV', 1, 2000, 5000, 'cred123');
      const result = revokeCredential(1, 'SP_ATTACKER', 3000);
      expect(result.err).toBe(202);
    });

    it('should validate credential expiry', () => {
      registerIssuer('SP_GOV', 'Government', 'government');
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      issueCredential(1, 'SP_GOV', 1, 2000, 5000, 'cred123');
      expect(isCredentialValid(1, 4000).ok).toBe(true);
      expect(isCredentialValid(1, 6000).ok).toBe(false);
    });
  });

  describe('Claims', () => {
    it('should add claim by identity owner', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = addClaim(1, 'SP_USER1', 'email', 'email123', 2000, true);
      expect(result.ok).toBe(1);
      expect(mockContract.claims.get(1)).toBeDefined();
    });

    it('should add verified claim by trusted issuer', () => {
      registerIssuer('SP_GOV', 'Government', 'government');
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      addClaim(1, 'SP_GOV', 'verified-email', 'email123', 2000, true);
      expect(mockContract.claims.get(1)?.isVerified).toBe(true);
    });

    it('should reject duplicate claims', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      addClaim(1, 'SP_USER1', 'email', 'email123', 2000, true);
      const result = addClaim(1, 'SP_USER1', 'email', 'email456', 3000, true);
      expect(result.err).toBe(210);
    });

    it('should reject claim by unauthorized user', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = addClaim(1, 'SP_ATTACKER', 'email', 'email123', 2000, true);
      expect(result.err).toBe(202);
    });
  });

  describe('Data Access Control', () => {
    it('should grant data access', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = grantDataAccess(1, 'SP_USER1', 'SP_SERVICE', 'email', 2000, 5000);
      expect(result.ok).toBe(true);
    });

    it('should reject access grant with invalid dates', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = grantDataAccess(1, 'SP_USER1', 'SP_SERVICE', 'email', 5000, 2000);
      expect(result.err).toBe(204);
    });

    it('should revoke data access', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      grantDataAccess(1, 'SP_USER1', 'SP_SERVICE', 'email', 2000, 5000);
      const result = revokeDataAccess(1, 'SP_USER1', 'SP_SERVICE', 'email');
      expect(result.ok).toBe(true);
      
      const key = '1-SP_SERVICE-email';
      expect(mockContract.dataAccessGrants.get(key)?.isActive).toBe(false);
    });

    it('should reject access operations by non-owner', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = grantDataAccess(1, 'SP_ATTACKER', 'SP_SERVICE', 'email', 2000, 5000);
      expect(result.err).toBe(202);
    });
  });

  describe('Attestations', () => {
    it('should add attestation by trusted issuer', () => {
      registerIssuer('SP_VERIFIER', 'Verifier', 'verifier');
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = addAttestation(1, 'SP_VERIFIER', 'identity', 2000, 85);
      expect(result.ok).toBe(true);
    });

    it('should increase reputation with attestation', () => {
      registerIssuer('SP_VERIFIER', 'Verifier', 'verifier');
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      addAttestation(1, 'SP_VERIFIER', 'identity', 2000, 85);
      expect(mockContract.reputation.get(1)?.trustScore).toBe(53);
      expect(mockContract.reputation.get(1)?.attestationCount).toBe(1);
    });

    it('should reject attestation from untrusted source', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = addAttestation(1, 'SP_UNTRUSTED', 'identity', 2000, 85);
      expect(result.err).toBe(209);
    });

    it('should reject invalid confidence level', () => {
      registerIssuer('SP_VERIFIER', 'Verifier', 'verifier');
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = addAttestation(1, 'SP_VERIFIER', 'identity', 2000, 150);
      expect(result.err).toBe(204);
    });
  });

  describe('Verification Process', () => {
    it('should request verification', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = requestVerification(1, 'SP_USER1', 'SP_VERIFIER', 2000, 'KYC');
      expect(result.ok).toBe(1);
      expect(mockContract.verificationRequests.get(1)?.status).toBe('pending');
    });

    it('should complete verification successfully', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      requestVerification(1, 'SP_USER1', 'SP_VERIFIER', 2000, 'KYC');
      const result = completeVerification(1, 'SP_VERIFIER', 3000, true);
      expect(result.ok).toBe(true);
      expect(mockContract.identities.get(1)?.isVerified).toBe(true);
      expect(mockContract.identities.get(1)?.status).toBe(1);
    });

    it('should increase reputation on successful verification', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      requestVerification(1, 'SP_USER1', 'SP_VERIFIER', 2000, 'KYC');
      completeVerification(1, 'SP_VERIFIER', 3000, true);
      expect(mockContract.reputation.get(1)?.trustScore).toBe(60);
      expect(mockContract.reputation.get(1)?.verificationCount).toBe(1);
    });

    it('should reject verification completion by wrong verifier', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      requestVerification(1, 'SP_USER1', 'SP_VERIFIER', 2000, 'KYC');
      const result = completeVerification(1, 'SP_ATTACKER', 3000, true);
      expect(result.err).toBe(202);
    });
  });

  describe('Relationships', () => {
    it('should establish relationship between identities', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      createIdentity('SP_USER2', 'did:stacks:user2', 1000, 'meta456');
      const result = establishRelationship('SP_USER1', 2, 'colleague', 2000);
      expect(result.ok).toBe(true);
    });

    it('should reject relationship with non-existent identity', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = establishRelationship('SP_USER1', 999, 'colleague', 2000);
      expect(result.err).toBe(201);
    });
  });

  describe('Backup and Recovery', () => {
    it('should add backup key', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123', 'SP_RECOVERY');
      const result = addBackupKey(1, 'SP_USER1', 'key123', 2000);
      expect(result.ok).toBe(1);
      expect(mockContract.backupKeys.get('1-1')).toBeDefined();
    });

    it('should reject backup key addition by non-owner', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = addBackupKey(1, 'SP_ATTACKER', 'key123', 2000);
      expect(result.err).toBe(202);
    });

    it('should support multiple backup keys', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      addBackupKey(1, 'SP_USER1', 'key1', 2000);
      const result = addBackupKey(1, 'SP_USER1', 'key2', 3000);
      expect(result.ok).toBe(2);
    });
  });

  describe('Identity Status Management', () => {
    it('should update identity status by owner', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = updateIdentityStatus(1, 'SP_USER1', 2, 2000);
      expect(result.ok).toBe(true);
      expect(mockContract.identities.get(1)?.status).toBe(2);
    });

    it('should allow admin to update any identity status', () => {
      createIdentity('SP_USER1', 'did:stacks:user1', 1000, 'meta123');
      const result = updateIdentityStatus(1, mockContract.owner, 3, 2000);
      expect(result.ok).toBe(true);
      expect(mockContract.identities.get(1)?.status).toBe(3);