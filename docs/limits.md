# What it cannot do

[Back](../README.md)

A green test here is strong evidence, no proof. Run your most important flows on a real test account too.

- **Your own rights are not checked.** Whoever runs Terraform is an administrator here. The policies of keys, queues and workflow roles are checked, but not whether your pipeline may create a bucket.
- **Only 22 services were compared with AWS**, and of these only the operations that the recordings use: ACM, Application Auto Scaling, Auto Scaling, CloudFront, CloudTrail, CloudWatch, CloudWatch Logs, DynamoDB, EC2, ECS, ELB, EventBridge, IAM, KMS, Lambda, S3, S3 Control, SNS, SQS, SSM parameters, Step Functions, STS. Everything else is plain moto.
- **Nothing really runs:** no Lambda code, no containers, no servers, no website. Step Functions carries out steps on DynamoDB.
- **Time is only roughly right.** On AWS an alarm is checked after 15 to more than 70 seconds, a server ends after 22 to 58. Here it is one fixed time.
- **Files are not copied** to another region by S3 replication. Copies of DynamoDB tables work.
- **Images:** only a part of AWS's machine images is known.
- A role that does not exist takes two minutes to be reported: the AWS provider repeats this request, on real AWS too.
- Windows is not tested.
