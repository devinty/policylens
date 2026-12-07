# PolicyLens build-in-public posts

## Day 1

I’m building PolicyLens, an open-source AWS IAM policy analyzer for small AI teams. The first five rules catch wildcard grants, broad S3 access, and risky permissions like passing any role. Each rule has tests with synthetic policies.

## Day 2

PolicyLens has a browser UI now. Paste an IAM policy or upload a JSON file to see which statement triggered each finding. The app analyzes policies in memory and keeps their contents out of logs.

## Day 3

PolicyLens now has eight rules, including checks for broad Bedrock invocation and SageMaker job creation. The 0–100 score helps you decide where to start. Each finding includes example IAM JSON you can adapt.

## Day 4

I added optional OpenAI and Anthropic summaries with a suggested fix order. The provider gets rule names, severities, and counts. The policy stays with the app, and the full rule-based report works without an API key.

## Day 5

PolicyLens reports now export as Markdown or PDF. Drop the Markdown into a PR or share a PDF with a teammate. Both include the score, the affected statements, and example fixes.

## Day 6

I added a Dockerfile and a Render deploy guide. The README now walks through running PolicyLens locally, explains all eight rules, and shows how the score is calculated.

## Day 7

The PolicyLens MVP is on GitHub. I added a landing page and 15 synthetic demo policies you can load from a dropdown. If you review IAM for AI workloads, which permission would you want it to flag next?

https://github.com/devinty/policylens
