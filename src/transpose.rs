use core::array;

#[cfg(target_arch = "x86")]
use core::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

/// Transpose a matrix whose rows pack bits least significant bit first.
/// `input_stride` is the byte distance between the starts of consecutive rows.
/// Input row padding after the last logical byte is skipped and may be omitted
/// for the final row.
/// `scratch` holds eight packed output rows of `input_rows.div_ceil(8)` bytes.
/// `emit` receives up to eight consecutive output rows per call, in order,
/// with the unused high bits of each row cleared.
/// A zero dimension produces no callbacks.
#[inline(always)]
pub(crate) fn transpose_matrix(
    input: &[u8],
    input_rows: usize,
    input_columns: usize,
    input_stride: usize,
    scratch: &mut [u8],
    emit: impl FnMut(&[u8]),
) {
    #[cfg(all(feature = "opt-simd", any(target_arch = "x86", target_arch = "x86_64")))]
    if std::arch::is_x86_feature_detected!("sse2") {
        // SAFETY: SSE2 is available on this CPU.
        unsafe {
            transpose::<true>(
                input,
                input_rows,
                input_columns,
                input_stride,
                scratch,
                emit,
            )
        };
        return;
    }
    // SAFETY: The portable backend has no CPU feature requirements.
    unsafe {
        transpose::<false>(
            input,
            input_rows,
            input_columns,
            input_stride,
            scratch,
            emit,
        )
    };
}

/// If `SSE2` is true, the CPU must support SSE2.
#[inline(always)]
unsafe fn transpose<const SSE2: bool>(
    input: &[u8],
    input_rows: usize,
    input_columns: usize,
    input_stride: usize,
    scratch: &mut [u8],
    mut emit: impl FnMut(&[u8]),
) {
    if input_rows == 0 || input_columns == 0 {
        return;
    }

    let input_width = input_columns.div_ceil(8);
    assert!(input_stride >= input_width);
    assert!(input.len() >= input_width);
    assert!(input_rows - 1 <= (input.len() - input_width) / input_stride);
    // With fixed dimensions, this exact bound lets the optimizer eliminate gather checks.
    let input = &input[..(input_rows - 1) * input_stride + input_width];

    let output_width = input_rows.div_ceil(8);
    let scratch = &mut scratch[..8 * output_width];
    let tail_rows = input_columns % 8;
    for byte_index in 0..input_width {
        // One input byte column becomes up to eight output rows.
        let column = &input[byte_index..];
        let mut row = 0;

        // Transpose 16x8 blocks first when SSE2 is available.
        #[cfg(all(feature = "opt-simd", any(target_arch = "x86", target_arch = "x86_64")))]
        if SSE2 {
            while input_rows - row >= 16 {
                let bytes = gather::<16>(&column[row * input_stride..], input_stride);
                // SAFETY: The caller checked SSE2.
                unsafe { transpose_16x8(bytes, scratch, output_width, row / 8) };
                row += 16;
            }
        }

        // Transpose the remaining full 8x8 blocks.
        while input_rows - row >= 8 {
            let bytes = gather::<8>(&column[row * input_stride..], input_stride);
            transpose_8x8(bytes, scratch, output_width, row / 8);
            row += 8;
        }

        // Zero-pad the last block if fewer than eight input rows remain.
        if row < input_rows {
            let mut bytes = [0; 8];
            for (lane, byte) in bytes[..input_rows - row].iter_mut().enumerate() {
                *byte = column[(row + lane) * input_stride];
            }
            transpose_8x8(bytes, scratch, output_width, row / 8);
        }

        // Skip output rows that come from padding bits in the last input byte.
        let output_rows = if tail_rows != 0 && byte_index == input_width - 1 {
            tail_rows
        } else {
            8
        };

        emit(&scratch[..output_rows * output_width]);
    }
}

/// Read the byte at `column` and the corresponding byte in the next `N - 1` rows.
#[inline(always)]
fn gather<const N: usize>(column: &[u8], stride: usize) -> [u8; N] {
    array::from_fn(|lane| column[lane * stride])
}

#[inline(always)]
fn transpose_8x8(bytes: [u8; 8], output: &mut [u8], width: usize, offset: usize) {
    let mut tile = u64::from_le_bytes(bytes);
    // Swap the differing row and column index bits, one index bit at a time.
    for (shift, mask) in [
        (7, 0x00AA_00AA_00AA_00AA),
        (14, 0x0000_CCCC_0000_CCCC),
        (28, 0x0000_0000_F0F0_F0F0),
    ] {
        let swap = (tile ^ (tile >> shift)) & mask;
        tile ^= swap ^ (swap << shift);
    }
    for (row, byte) in output.chunks_exact_mut(width).zip(tile.to_le_bytes()) {
        row[offset] = byte;
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse2")]
#[inline]
fn transpose_16x8(bytes: [u8; 16], output: &mut [u8], width: usize, offset: usize) {
    // SAFETY: `bytes` provides 16 readable bytes, with no alignment requirement.
    let mut tile = unsafe { _mm_loadu_si128(bytes.as_ptr().cast()) };
    // Movemask collects the high bit first. Doubling shifts each byte independently.
    for row in output.chunks_exact_mut(width).rev() {
        let mask = _mm_movemask_epi8(tile) as u16;
        row[offset..offset + 2].copy_from_slice(&mask.to_le_bytes());
        tile = _mm_add_epi8(tile, tile);
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(feature = "std"))]
    use alloc::{vec, vec::Vec};
    use hybrid_array::typenum::Unsigned;

    use super::*;
    use crate::parameter::{OWF128, OWF128EM, OWF192, OWF192EM, OWF256, OWF256EM, OWFParameters};

    fn check(rows: usize, columns: usize, stride: usize) {
        let len = if rows == 0 || columns == 0 {
            0
        } else {
            (rows - 1) * stride + columns.div_ceil(8)
        };
        let mut state = 0x1234_5678u32;
        let input: Vec<_> = (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();

        let width = rows.div_ceil(8);
        let mut expected = vec![0; columns * width];
        for row in 0..rows {
            for column in 0..columns {
                let bit = (input[row * stride + column / 8] >> (column % 8)) & 1;
                expected[column * width + row / 8] |= bit << (row % 8);
            }
        }

        for portable in [true, false] {
            let mut scratch = vec![0xff; 8 * width + 1];
            let emitted_rows = if rows == 0 { 0 } else { columns };
            let mut tile_starts = (0..emitted_rows).step_by(8);
            let emit = |bytes: &[u8]| {
                let first_row = tile_starts.next().expect("extra output tile");
                let end_row = first_row + (columns - first_row).min(8);
                assert_eq!(
                    bytes,
                    &expected[first_row * width..end_row * width],
                    "{rows}x{columns}, stride {stride}, portable {portable}, output row {first_row}"
                );
            };
            if portable {
                // SAFETY: The portable backend has no CPU feature requirements.
                unsafe { transpose::<false>(&input, rows, columns, stride, &mut scratch, emit) };
            } else {
                transpose_matrix(&input, rows, columns, stride, &mut scratch, emit);
            }
            assert_eq!(tile_starts.next(), None);
            assert_eq!(scratch[8 * width], 0xff);
        }
    }

    #[test]
    fn tile_boundaries_and_strides() {
        for rows in 0..=33 {
            for columns in 0usize..=33 {
                let width = columns.div_ceil(8);
                check(rows, columns, width);
                check(rows, columns, width + 3);
            }
        }
    }

    #[test]
    fn witness_dimensions() {
        fn check_witness<O: OWFParameters>() {
            check(O::Lambda::USIZE, O::L::USIZE, O::LBytes::USIZE);
        }

        check_witness::<OWF128>();
        check_witness::<OWF192>();
        check_witness::<OWF256>();
        check_witness::<OWF128EM>();
        check_witness::<OWF192EM>();
        check_witness::<OWF256EM>();
    }

    #[test]
    fn gate_hashes() {
        for gates in [511, 512, 513] {
            check(gates, 10, 2);
            check(gates, 10, 5);
        }
    }

    #[test]
    fn lsb_first_and_zero_padding() {
        let input = [
            0b0000_0001,
            0b1111_1110,
            0b1000_0000,
            0b1111_1100,
            0,
            0b1111_1101,
        ];
        let mut scratch = [0xff; 8];
        let expected = [1, 0, 0, 0, 0, 0, 0, 2, 4, 1];
        let mut tiles = expected.chunks(8);
        transpose_matrix(&input, 3, 10, 2, &mut scratch, |bytes| {
            assert_eq!(bytes, tiles.next().expect("extra output tile"));
        });
        assert_eq!(tiles.next(), None);
    }
}
