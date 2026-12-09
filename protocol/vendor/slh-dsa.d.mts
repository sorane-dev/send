export interface SignerAlgorithm {
  lengths: {
    publicKey: number;
    secretKey: number;
    signature: number;
    seed?: number;
  };
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(msg: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(signature: Uint8Array, msg: Uint8Array, publicKey: Uint8Array): boolean;
}

export declare const slh_dsa_sha2_128f: SignerAlgorithm;
export declare const slh_dsa_shake_128f: SignerAlgorithm;
export declare const slh_dsa_sha2_256f: SignerAlgorithm;
export declare const slh_dsa_shake_256f: SignerAlgorithm;
