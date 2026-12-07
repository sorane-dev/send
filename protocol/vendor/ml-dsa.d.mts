export interface MlDsaAlgorithm {
  keygen(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean;
}

export const ml_dsa65: MlDsaAlgorithm;
export const ml_dsa87: MlDsaAlgorithm;
