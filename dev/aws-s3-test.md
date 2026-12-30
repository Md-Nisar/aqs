# Test AQS on AWS S3 from your machine

`scripts/aws_test.py` starts AQS in Docker with your bucket as its store, uploads Parquet and CSV files, runs queries, reads a large result, checks what workers can reach, and cleans up. It uploads about 20 MB.

## You need

- Docker with Compose 2.24.4 or later (`docker compose version`)
- curl 7.86 or later (`curl --version`)
- Python 3.9 or later, without extra packages
- An AWS account

## Steps

1. **Create a new, empty bucket** that is used for nothing else. Leave versioning off, or old versions of the test files stay behind.

2. **Create an access key** with only these permissions. Replace `BUCKET`:

   ```json
   {"Version": "2012-10-17", "Statement": [
     {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads"], "Resource": "arn:aws:s3:::BUCKET"},
     {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"], "Resource": "arn:aws:s3:::BUCKET/*"}
   ]}
   ```

3. **Fill in the settings.** Git ignores `.env.aws`; never commit or share it.

   ```sh
   cp deploy/aws-test.env.example .env.aws
   ```

   | Name | Value |
   | --- | --- |
   | `AQS_BUCKET` | Name of the bucket |
   | `S3_REGION` | Its region, such as `eu-west-1` |
   | `S3_ACCESS_KEY`, `S3_SECRET_KEY` | The key from step 2 |
   | `AWS_SESSION_TOKEN` | Only for temporary credentials |

4. **Build the image.** The first build compiles DuckDB and takes a while.

   ```sh
   docker build -t aqs:local .
   ```

5. **Run the test.** It ends with `AWS test passed`.

   ```sh
   python3 scripts/aws_test.py
   ```

To try it without AWS first, run `python3 scripts/aws_test.py --local`. It needs steps 4 and 5 only, and `openssl`.

## What it does to your bucket and machine

- It refuses a bucket that is not empty and changes nothing in it.
- Otherwise it empties the bucket at the end, also after a failure. Do not use the bucket for anything else during the run.
- It runs in its own Compose project, `aqs-awstest`, and removes it afterwards. Another AQS installation on the machine is not touched.

## If it fails

| Message | Likely cause |
| --- | --- |
| `cannot list the bucket: HTTP 403` | Wrong key, or `s3:ListBucket` is missing |
| `cannot list the bucket: HTTP 301` or `400` | `S3_REGION` is not the bucket's region |
| `cannot list the bucket: HTTP 404` | Wrong bucket name |
| `the bucket is not empty` | Use another bucket, or empty this one yourself |
| `No such image: aqs:local` | Step 4 is missing |
| Port already in use | Set another one: `AQS_TEST_PORT=18099 python3 scripts/aws_test.py` |

The output has no keys, but look through it before you share it.

AWS China regions and S3 access points are not supported. To run AQS on S3 for real, see [Operations](../docs/operations.md#aws-s3).
