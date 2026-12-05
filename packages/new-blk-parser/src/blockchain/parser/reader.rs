use super::*;

use bellscoin::{OutPoint, Witness, consensus::Decodable};
use byteorder::{LittleEndian, ReadBytesExt};
use proto::{
    MerkleBranch,
    block::{AuxPowExtension, Block},
    header::BlockHeader,
    tx::{RawTx, TxInput, TxOutput},
    varuint::VarUint,
};

/// Trait for structured reading of blockchain data
pub trait BlockchainRead: Read {
    #[inline]
    fn read_256hash(&mut self) -> Result<[u8; 32]> {
        let mut arr = [0u8; 32];
        self.read_exact(arr.borrow_mut())?;
        Ok(arr)
    }

    #[inline]
    fn read_u8_vec(&mut self, count: u32) -> Result<Vec<u8>> {
        let mut arr = vec![0u8; count as usize];
        self.read_exact(arr.borrow_mut())?;
        Ok(arr)
    }

    /// Reads a block as specified here: https://en.bitcoin.it/wiki/Protocol_specification#block
    fn read_block(&mut self, size: u32, coin: CoinType) -> Result<Block> {
        let header = self.read_block_header()?;
        // Parse AuxPow data if present. Only on coins that support merged mining:
        // on Wojakcoin version bit 8 is an ordinary bit and no payload follows.
        let aux_pow_extension = if coin.auxpow && header.version & (1 << 8) != 0 {
            Some(self.read_aux_pow_extension(coin)?)
        } else {
            None
        };
        let tx_count = VarUint::read_from(self)?;
        let txs = self.read_txs(tx_count.value, coin)?;
        Ok(Block::new(size, header, aux_pow_extension, tx_count, txs))
    }

    fn read_block_header(&mut self) -> Result<BlockHeader> {
        let version = self.read_u32::<LittleEndian>()?;
        let prev_hash = sha256d::Hash::from_byte_array(self.read_256hash()?);
        let merkle_root = sha256d::Hash::from_byte_array(self.read_256hash()?);
        let timestamp = self.read_u32::<LittleEndian>()?;
        let bits = self.read_u32::<LittleEndian>()?;
        let nonce = self.read_u32::<LittleEndian>()?;

        Ok(BlockHeader {
            version,
            prev_hash,
            merkle_root,
            timestamp,
            bits,
            nonce,
        })
    }

    fn read_txs(&mut self, tx_count: u64, coin: CoinType) -> Result<Vec<RawTx>> {
        (0..tx_count).map(|_| self.read_tx(coin)).collect()
    }

    /// Reads a transaction as specified here: https://en.bitcoin.it/wiki/Protocol_specification#tx
    fn read_tx(&mut self, coin: CoinType) -> Result<RawTx> {
        let mut flags = 0u8;
        let version = self.read_u32::<LittleEndian>()?;

        // Parse transaction inputs and check if this transaction contains segwit data
        let mut in_count = VarUint::read_from(self)?;
        if in_count.value == 0 {
            flags = self.read_u8()?;
            in_count = VarUint::read_from(self)?
        }
        let mut inputs = self.read_tx_inputs(in_count.value)?;

        // Parse transaction outputs
        let out_count = VarUint::read_from(self)?;
        let outputs = self.read_tx_outputs(out_count.value)?;

        // Check if the witness flag is present
        if flags & 1 > 0 {
            for input in inputs.iter_mut() {
                input.witness = Witness::consensus_decode(self)?;
            }
        }
        let locktime = self.read_u32::<LittleEndian>()?;
        let tx = RawTx {
            version,
            in_count,
            inputs,
            out_count,
            outputs,
            locktime,
            coin,
        };
        Ok(tx)
    }

    fn read_tx_outpoint(&mut self) -> Result<OutPoint> {
        let txid = sha256d::Hash::from_byte_array(self.read_256hash()?);
        let index = self.read_u32::<LittleEndian>()?;

        Ok(OutPoint {
            txid: txid.into(),
            vout: index,
        })
    }

    fn read_tx_inputs(&mut self, input_count: u64) -> Result<Vec<TxInput>> {
        let mut inputs = Vec::with_capacity(input_count as usize);
        for _ in 0..input_count {
            let outpoint = self.read_tx_outpoint()?;
            let script_len = VarUint::read_from(self)?;
            let script_sig = self.read_u8_vec(script_len.value as u32)?;
            let seq_no = self.read_u32::<LittleEndian>()?;
            inputs.push(TxInput {
                outpoint,
                script_len,
                script_sig,
                seq_no,
                witness: Witness::default(),
            });
        }
        Ok(inputs)
    }

    fn read_tx_outputs(&mut self, output_count: u64) -> Result<Vec<TxOutput>> {
        let mut outputs = Vec::with_capacity(output_count as usize);
        for _ in 0..output_count {
            let value = self.read_u64::<LittleEndian>()?;
            let script_len = VarUint::read_from(self)?;
            let script_pubkey = self.read_u8_vec(script_len.value as u32)?;
            outputs.push(TxOutput {
                value,
                script_len,
                script_pubkey,
            });
        }
        Ok(outputs)
    }

    /// Reads a merkle branch as specified here https://en.bitcoin.it/wiki/Merged_mining_specification#Merkle_Branch
    /// This is mainly used for merged mining (AuxPoW).
    fn read_merkle_branch(&mut self) -> Result<MerkleBranch> {
        let branch_length = VarUint::read_from(self)?;
        let hashes = (0..branch_length.value)
            .map(|_| self.read_256hash())
            .collect::<Result<Vec<[u8; 32]>>>()?;
        let side_mask = self.read_u32::<LittleEndian>()?;
        Ok(MerkleBranch::new(hashes, side_mask))
    }

    /// Reads the additional AuxPow fields as specified here https://en.bitcoin.it/wiki/Merged_mining_specification#Aux_proof-of-work_block
    fn read_aux_pow_extension(&mut self, coin: CoinType) -> Result<AuxPowExtension> {
        let coinbase_tx = self.read_tx(coin)?;
        let block_hash = sha256d::Hash::from_byte_array(self.read_256hash()?);

        let coinbase_branch = self.read_merkle_branch()?;
        let blockchain_branch = self.read_merkle_branch()?;

        let parent_block = self.read_block_header()?;

        Ok(AuxPowExtension {
            coinbase_tx,
            block_hash,
            coinbase_branch,
            blockchain_branch,
            parent_block,
        })
    }
}

/// All types that implement `Read` and `Seek` get methods defined in `BlockchainRead`
/// for free.
impl<R: Read + Seek + ?Sized> BlockchainRead for R {}

/// Reader that XORs the data with a given key.
/// The block storage data is encrypted with a simple XOR operation
/// since Bitcoin Core 28.0.
/// See https://github.com/bitcoin/bitcoin/pull/28052
pub struct XorReader<R> {
    reader: R,
    xor_key: Option<Vec<u8>>,
    absolute_pos: u64,
}

impl<R: Seek + Read> XorReader<R> {
    pub fn new(reader: R, xor_key: Option<Vec<u8>>) -> XorReader<R> {
        Self {
            reader,
            xor_key,
            absolute_pos: 0,
        }
    }
}

impl<R: Read> Read for XorReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.reader.read(buf)?;
        if let Some(ref xor_key) = self.xor_key {
            for i in 0..n {
                buf[i] ^= xor_key[((i as u64 + self.absolute_pos) % xor_key.len() as u64) as usize];
            }
        }
        self.absolute_pos += n as u64;
        Ok(n)
    }
}

impl<R: Seek> Seek for XorReader<R> {
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.absolute_pos = self.reader.seek(pos)?;
        Ok(self.absolute_pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::coins::{Dogecoin, Wojakcoin};

    // Wojakcoin mainnet block 236,697: header version 0x25380100 has bit 8 set but
    // the block is a plain header + one coinbase tx (no AuxPoW; wojakcoind has no
    // merged mining). Parsing it as AuxPoW used to fail with "failed to fill whole buffer".
    const WJK_BLOCK_236697: &str = "0001382579e187b06a96c325383b3133baabf0c3495f42f617209f735c0000000000000087e1c58dffdb64629b1e76da112a4dda058669090d2fa5dfb3221a4e2014c188ba00f16add3c62190fb3de1f0102000000010000000000000000000000000000000000000000000000000000000000000000ffffffff1903999c03e9050ff5dd0400002f536f6c6f70726f6a6563742fffffffff03008d380c010000001976a9141cdbee430144d3a3a7c5fa77bdb4447139c6e8f788ac0084d7170000000017a9146a3856b1a911fc28344dc06626581da70f49f36f8700e1f5050000000017a9144cc738a67c2c46ae95639de9c3f715a65c88aae68700000000";
    const WJK_BLOCK_236696: &str = "00e0dd20900f12e4fdbcf5d559ea64ce3d3bb909b84b380763f4412a3b00000000000000d4ad304c08181fd06e87d182d2ed8379ee9deb52f3b68339eee9f40f41e2229a3a00f16a593a61193383269f0101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff5603989c03043a00f16a0afabe6d6d854504bc21a5138c6696c68231fb816806b012c020db6b2a32bcf0f653d8808500010000000000002400000d6f3a0001a3d89301132f4d696e696e672d44757463682f2d534f4c4f0000000003008d380c010000001976a9140cfd5d92ac895d808ecfc6585e4453c502c80da488ac0084d7170000000017a9146a3856b1a911fc28344dc06626581da70f49f36f8700e1f5050000000017a9144cc738a67c2c46ae95639de9c3f715a65c88aae68700000000";

    fn parse(hex_block: &str, coin: CoinType) -> Result<Block> {
        let bytes = hex::decode(hex_block).unwrap();
        let len = bytes.len();
        let mut cur = std::io::Cursor::new(bytes);
        let block = cur.read_block(0, coin)?;
        assert_eq!(cur.position() as usize, len, "block must be consumed exactly");
        Ok(block)
    }

    #[test]
    fn wojakcoin_block_with_version_bit_8_parses_without_auxpow() {
        let block = parse(WJK_BLOCK_236697, CoinType::from(Wojakcoin)).unwrap();
        assert_eq!(block.header.value.version, 0x25380100);
        assert!(block.aux_pow_extension.is_none());
        assert_eq!(block.tx_count.value, 1);
    }

    #[test]
    fn wojakcoin_block_without_version_bit_8_parses() {
        let block = parse(WJK_BLOCK_236696, CoinType::from(Wojakcoin)).unwrap();
        assert_eq!(block.header.value.version & (1 << 8), 0);
        assert!(block.aux_pow_extension.is_none());
    }

    #[test]
    fn auxpow_coins_still_look_for_auxpow_on_version_bit_8() {
        // The same bytes on an AuxPoW chain are (correctly) not a valid AuxPoW block.
        assert!(parse(WJK_BLOCK_236697, CoinType::from(Dogecoin)).is_err());
    }
}
