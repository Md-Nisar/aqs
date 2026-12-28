//! JSON rows. 64-bit integers, HUGEINT and DECIMAL become strings, because many clients
//! read JSON numbers as doubles and would silently change them.

use aqs_core::AqsError;
use arrow::{
    array::{Array, RecordBatch},
    datatypes::{DataType, FieldRef},
    error::ArrowError,
    util::display::{ArrayFormatter, FormatOptions},
};
use arrow_json::writer::{Encoder, EncoderFactory, EncoderOptions, NullableEncoder, make_encoder};
use std::{io::Write, sync::Arc};

#[derive(Debug)]
struct ExactNumbers;

struct Quoted<'a>(ArrayFormatter<'a>);

impl Encoder for Quoted<'_> {
    fn encode(&mut self, idx: usize, out: &mut Vec<u8>) {
        let _ = write!(out, "\"{}\"", self.0.value(idx));
    }
}

impl EncoderFactory for ExactNumbers {
    fn make_default_encoder<'a>(
        &self,
        _field: &'a FieldRef,
        array: &'a dyn Array,
        _options: &'a EncoderOptions,
    ) -> Result<Option<NullableEncoder<'a>>, ArrowError> {
        use DataType::*;
        let exact = matches!(
            array.data_type(),
            Int64 | UInt64 | Decimal32(..) | Decimal64(..) | Decimal128(..) | Decimal256(..)
        );
        if !exact {
            return Ok(None);
        }
        let formatter = ArrayFormatter::try_new(array, &FormatOptions::new())?;
        Ok(Some(NullableEncoder::new(Box::new(Quoted(formatter)), array.nulls().cloned())))
    }
}

/// Encodes rows as `[[…],[…]]`. Stops after the row that passes `max_bytes`, and always
/// encodes at least one. Returns the JSON and the number of rows in it.
pub fn rows(batches: &[RecordBatch], max_bytes: usize) -> Result<(Vec<u8>, u64), AqsError> {
    let options = EncoderOptions::default()
        .with_explicit_nulls(true)
        .with_encoder_factory(Arc::new(ExactNumbers));
    let mut out = vec![b'['];
    let mut count = 0;
    let mut write = || -> Result<(), ArrowError> {
        for batch in batches {
            let schema = batch.schema_ref().clone();
            let mut encoders = schema
                .fields()
                .iter()
                .zip(batch.columns())
                .map(|(f, c)| make_encoder(f, c.as_ref(), &options))
                .collect::<Result<Vec<_>, _>>()?;
            for row in 0..batch.num_rows() {
                if count > 0 {
                    if out.len() >= max_bytes {
                        return Ok(());
                    }
                    out.push(b',');
                }
                out.push(b'[');
                for (i, e) in encoders.iter_mut().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    if e.is_null(row) {
                        out.extend_from_slice(b"null");
                    } else {
                        e.encode(row, &mut out);
                    }
                }
                out.push(b']');
                count += 1;
            }
        }
        Ok(())
    };
    write().map_err(|e| {
        AqsError::invalid(format!("this result has a column type JSON cannot carry, request Arrow instead: {e}"))
    })?;
    out.push(b']');
    Ok((out, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arrow::{
        array::*,
        datatypes::{Field, Int32Type, Schema},
    };

    #[test]
    fn numbers_stay_exact_and_nulls_are_explicit() {
        let nested = StructArray::from(vec![(
            Arc::new(Field::new("n", DataType::Int64, true)),
            Arc::new(Int64Array::from(vec![Some(i64::MAX), None])) as ArrayRef,
        )]);
        let columns: Vec<(&str, ArrayRef)> = vec![
            ("i", Arc::new(Int64Array::from(vec![Some(9_007_199_254_740_993), None]))),
            ("d", Arc::new(Decimal128Array::from(vec![-12345, 5]).with_precision_and_scale(38, 2).unwrap())),
            ("s", Arc::new(nested)),
            ("small", Arc::new(Int32Array::from(vec![1, 2]))),
            ("f", Arc::new(Float64Array::from(vec![f64::NAN, 1.5]))),
            ("t", Arc::new(StringArray::from(vec!["a\"b", "é"]))),
            ("dict", Arc::new(vec!["x", "y"].into_iter().collect::<DictionaryArray<Int32Type>>())),
        ];
        let schema = Schema::new(
            columns.iter().map(|(n, a)| Field::new(*n, a.data_type().clone(), true)).collect::<Vec<_>>(),
        );
        let batch = RecordBatch::try_new(Arc::new(schema), columns.into_iter().map(|c| c.1).collect()).unwrap();
        let (json, n) = rows(std::slice::from_ref(&batch), 1 << 20).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(n, 2);
        assert_eq!(
            v,
            serde_json::json!([
                ["9007199254740993", "-123.45", {"n": "9223372036854775807"}, 1, null, "a\"b", "x"],
                [null, "0.05", {"n": null}, 2, 1.5, "é", "y"]
            ])
        );
        // The size limit still lets one row through.
        assert_eq!(rows(&[batch], 1).unwrap().1, 1);
        assert_eq!(rows(&[], 1).unwrap(), (b"[]".to_vec(), 0));
    }
}
