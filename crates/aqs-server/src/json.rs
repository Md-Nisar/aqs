//! JSON rows. 64-bit integers, HUGEINT and DECIMAL become strings, because many clients
//! read JSON numbers as doubles and would silently change them.

use aqs_core::{AqsError, ErrorCode};
use arrow::{
    array::{Array, AsArray, GenericListArray, GenericStringArray, OffsetSizeTrait, RecordBatch},
    datatypes::{ArrowNativeType, DataType, FieldRef},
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

/// Largest row that is encoded as JSON, by the estimate of [`size`].
pub const MAX_ROW: usize = 8 << 20;

/// The most that `text` can take as part of a JSON string: control characters need six bytes.
fn escaped(text: &[u8]) -> usize {
    text.iter().map(|b| if *b < 0x20 || matches!(b, b'"' | b'\\') { 6 } else { 1 }).sum()
}

/// The most that values can take as JSON, each with a comma after it. An encoder writes a value
/// whole, so this has to be known before, and raw sizes say little: lists of structs repeat
/// the names of their fields, and a boolean grows from one bit to five characters.
fn values_size(a: &dyn Array) -> usize {
    fn strings<O: OffsetSizeTrait>(a: &GenericStringArray<O>) -> usize {
        let (from, to) = (a.value_offsets()[0].as_usize(), a.value_offsets()[a.len()].as_usize());
        escaped(&a.value_data()[from..to])
    }
    fn list<O: OffsetSizeTrait>(a: &GenericListArray<O>) -> usize {
        let (from, to) = (a.value_offsets()[0].as_usize(), a.value_offsets()[a.len()].as_usize());
        values_size(a.values().slice(from, to - from).as_ref())
    }
    use DataType::*;
    let n = a.len();
    if n == 0 {
        return 0;
    }
    // Quotes or brackets, or `null`, and a comma.
    let around = n.saturating_mul(5);
    let inside = match a.data_type() {
        Null | Boolean => n,
        Int8 | Int16 | Int32 | UInt8 | UInt16 | UInt32 => n.saturating_mul(11),
        Int64 | UInt64 => n.saturating_mul(20),
        Float16 | Float32 | Float64 => n.saturating_mul(25),
        Utf8 => strings(a.as_string::<i32>()),
        LargeUtf8 => strings(a.as_string::<i64>()),
        Utf8View => a.as_string_view().iter().flatten().map(|v| escaped(v.as_bytes())).sum(),
        // Hexadecimal.
        Binary => a.as_binary::<i32>().iter().flatten().map(|v| v.len() * 2).sum(),
        LargeBinary => a.as_binary::<i64>().iter().flatten().map(|v| v.len() * 2).sum(),
        BinaryView => a.as_binary_view().iter().flatten().map(|v| v.len() * 2).sum(),
        FixedSizeBinary(width) => n.saturating_mul(usize::try_from(*width).unwrap_or(0) * 2),
        List(_) => list(a.as_list::<i32>()),
        LargeList(_) => list(a.as_list::<i64>()),
        FixedSizeList(..) => values_size(a.as_fixed_size_list().values().as_ref()),
        Struct(fields) => {
            let names: usize = fields.iter().map(|f| escaped(f.name().as_bytes()) + 3).sum();
            let values = a.as_struct().columns().iter().map(|c| values_size(c.as_ref()));
            values.fold(n.saturating_mul(names), usize::saturating_add)
        }
        Map(..) => {
            let map = a.as_map();
            let offsets = map.value_offsets();
            let (from, to) = (offsets[0].as_usize(), offsets[n].as_usize());
            let part = |c: &dyn Array| values_size(c.slice(from, to - from).as_ref());
            part(map.keys().as_ref()).saturating_add(part(map.values().as_ref()))
        }
        // ENUM. Only the values in use count, and each one as often as it is used.
        Dictionary(..) => {
            let d = a.as_any_dictionary();
            if d.values().is_empty() {
                0
            } else {
                let sizes = d.normalized_keys().into_iter().enumerate();
                sizes.filter(|(i, _)| a.is_valid(*i)).map(|(_, k)| values_size(d.values().slice(k, 1).as_ref())).sum()
            }
        }
        // Dates, times, intervals and decimals of up to 76 digits.
        _ => n.saturating_mul(90),
    };
    around.saturating_add(inside)
}

fn batch_size(b: &RecordBatch) -> usize {
    b.columns().iter().map(|c| values_size(c.as_ref())).fold(b.num_rows().saturating_mul(3), usize::saturating_add)
}

/// The most that these rows can take as JSON.
pub fn size(batches: &[RecordBatch]) -> usize {
    batches.iter().map(batch_size).fold(2, usize::saturating_add)
}

/// Encodes rows as `[[…],[…]]`. Stops after the row that passes `max_bytes`, or before one
/// larger than [`MAX_ROW`]. That is an error for the first row; any other is always encoded.
/// Returns the JSON and the number of rows in it.
pub fn rows(batches: &[RecordBatch], max_bytes: usize) -> Result<(Vec<u8>, u64), AqsError> {
    let options = EncoderOptions::default().with_explicit_nulls(true).with_encoder_factory(Arc::new(ExactNumbers));
    let mut out = vec![b'['];
    let mut count = 0;
    let unsuitable = |e: ArrowError| {
        AqsError::invalid(format!("this result has a column type JSON cannot carry, request Arrow instead: {e}"))
    };
    let mut write = || -> Result<(), AqsError> {
        for batch in batches {
            let all_fit = batch_size(batch) <= MAX_ROW;
            let schema = batch.schema_ref().clone();
            let mut encoders = schema
                .fields()
                .iter()
                .zip(batch.columns())
                .map(|(f, c)| make_encoder(f, c.as_ref(), &options))
                .collect::<Result<Vec<_>, _>>()
                .map_err(unsuitable)?;
            for row in 0..batch.num_rows() {
                let fits = all_fit || batch_size(&batch.slice(row, 1)) <= MAX_ROW;
                if count == 0 && !fits {
                    return Err(AqsError::new(
                        ErrorCode::ResultTooLarge,
                        "the next row is too large for JSON (about 8 MB), request Arrow instead",
                    ));
                }
                if count > 0 {
                    if out.len() >= max_bytes || !fits {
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
    write()?;
    out.push(b']');
    Ok((out, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arrow::{
        array::*,
        buffer::OffsetBuffer,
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
        let schema =
            Schema::new(columns.iter().map(|(n, a)| Field::new(*n, a.data_type().clone(), true)).collect::<Vec<_>>());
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
        assert!(json.len() <= size(std::slice::from_ref(&batch)));
        // The size limit still lets one row through.
        assert_eq!(rows(&[batch], 1).unwrap().1, 1);
        assert_eq!(rows(&[], 1).unwrap(), (b"[]".to_vec(), 0));
    }

    fn strings(values: &[&str]) -> RecordBatch {
        RecordBatch::try_from_iter([("s", Arc::new(StringArray::from(values.to_vec())) as ArrayRef)]).unwrap()
    }

    #[test]
    fn a_row_that_grows_too_large_is_left_to_arrow() {
        // 2 MB become 12 MB.
        let big = "\u{1}".repeat(2 << 20);
        let batch = strings(&["a", "b", &big, "c"]);
        let (json, n) = rows(std::slice::from_ref(&batch), 1 << 30).unwrap();
        assert_eq!((json.as_slice(), n), (&b"[[\"a\"],[\"b\"]]"[..], 2));
        let e = rows(&[batch.slice(2, 2)], 1 << 30).unwrap_err();
        assert_eq!(e.code, ErrorCode::ResultTooLarge);
        assert_eq!(rows(&[batch.slice(3, 1)], 1 << 30).unwrap().1, 1);

        // Names count for every struct: 4 MB of integers, but 100 characters for each.
        let n = 1 << 20;
        let field = Arc::new(Field::new("n".repeat(100), DataType::Int32, true));
        let inner = StructArray::from(vec![(field, Arc::new(Int32Array::from(vec![1; n])) as ArrayRef)]);
        let item = Arc::new(Field::new("item", inner.data_type().clone(), true));
        let list = ListArray::new(item, OffsetBuffer::from_lengths([n]), Arc::new(inner), None);
        let batch = RecordBatch::try_from_iter([("l", Arc::new(list) as ArrayRef)]).unwrap();
        assert_eq!(rows(&[batch], 1 << 30).unwrap_err().code, ErrorCode::ResultTooLarge);
    }

    #[test]
    fn the_estimate_is_never_too_small() {
        let n = 50usize;
        let text = |i: usize| ["", "plain", "\"\\\u{0}\u{1f}\u{7f}", "é\u{2028}😀"][i % 4];
        let strings: StringArray = (0..n).map(|i| (i % 7 != 0).then(|| text(i))).collect();
        let bytes: BinaryArray = (0..n).map(|i| (i % 5 != 0).then(|| vec![0xff; i])).collect();
        let floats: Float64Array = (0..n).map(|i| Some(-f64::MIN_POSITIVE / (i + 1) as f64)).collect();
        let more: Float32Array = (0..n).map(|i| Some(f32::MAX / (i + 1) as f32)).collect();
        let times = TimestampMicrosecondArray::from(vec![-62_135_596_800_000_001; n]).with_timezone("+13:45");
        let spans = IntervalMonthDayNanoArray::from(vec![
            arrow::datatypes::IntervalMonthDayNano::new(
                i32::MIN + 1,
                i32::MIN + 1,
                i64::MIN + 1
            );
            n
        ]);
        let wide =
            Decimal256Array::from(vec![arrow::datatypes::i256::MIN; n]).with_precision_and_scale(76, 38).unwrap();
        let enums: DictionaryArray<Int32Type> = (0..n).map(|i| (i % 3 != 0).then(|| text(i))).collect();
        let mut map = MapBuilder::new(None, StringBuilder::new(), Int64Builder::new());
        for i in 0..n {
            for k in 0..i % 4 {
                map.keys().append_value(text(k));
                map.values().append_option((k != 1).then_some(i64::MIN));
            }
            map.append(i % 6 != 0).unwrap();
        }
        let item = Arc::new(Field::new("item", DataType::Utf8, true));
        let lengths: OffsetBuffer<i32> = OffsetBuffer::from_lengths((0..n).map(|i| i % 3));
        let values = strings.slice(0, lengths.last().as_usize().min(n));
        let lists = ListArray::new(
            item.clone(),
            OffsetBuffer::from_lengths((0..n).map(|i| usize::from(i < values.len()))),
            Arc::new(values),
            None,
        );
        let fixed = FixedSizeListArray::new(item, 1, Arc::new(strings.clone()), None);
        let nested = StructArray::from(vec![
            (Arc::new(Field::new("a\"\n", strings.data_type().clone(), true)), Arc::new(strings.clone()) as ArrayRef),
            (Arc::new(Field::new("", lists.data_type().clone(), true)), Arc::new(lists.clone()) as ArrayRef),
        ]);
        let columns: Vec<ArrayRef> = vec![
            Arc::new(NullArray::new(n)),
            Arc::new(BooleanArray::from(vec![false; n])),
            Arc::new(Int8Array::from(vec![i8::MIN; n])),
            Arc::new(Int32Array::from(vec![i32::MIN; n])),
            Arc::new(Int64Array::from(vec![i64::MIN; n])),
            Arc::new(UInt64Array::from(vec![u64::MAX; n])),
            Arc::new(Decimal128Array::from(vec![i128::MIN / 4; n]).with_precision_and_scale(38, 10).unwrap()),
            Arc::new(Date32Array::from(vec![-719_162; n])),
            Arc::new(Time64MicrosecondArray::from(vec![86_399_999_999; n])),
            Arc::new(wide),
            Arc::new(times),
            Arc::new(spans),
            Arc::new(floats),
            Arc::new(more),
            Arc::new(bytes),
            Arc::new(enums),
            Arc::new(map.finish()),
            Arc::new(lists),
            Arc::new(fixed),
            Arc::new(nested),
            Arc::new(strings),
        ];
        for c in columns {
            let batch = RecordBatch::try_from_iter_with_nullable([("c", c.clone(), true)]).unwrap();
            for (from, len) in [(0, n), (7, 20), (n - 1, 1)] {
                let part = [batch.slice(from, len)];
                let (json, count) = rows(&part, usize::MAX).unwrap();
                serde_json::from_slice::<serde_json::Value>(&json).unwrap();
                assert_eq!(count, len as u64);
                assert!(json.len() <= size(&part), "{}: {} > {}", c.data_type(), json.len(), size(&part));
            }
        }
    }
}
