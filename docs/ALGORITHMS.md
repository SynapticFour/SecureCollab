# SPDX-License-Identifier: Apache-2.0

# Algorithms

Inputs, approximate times, and the statistic each algorithm computes. The interface in `frontend/app/layout.tsx` is for synthetic or test data only. It says not to upload real patient data. The "Clinical use case" column is that statistic. It is not a clearance to analyse patient data.

Times are estimates on a typical single core. CKKS operations are CPU-bound.

| Algorithm | Inputs | Approx. time (1k rows) | Clinical use case |
|-----------|--------|------------------------|-------------------|
| Descriptive Statistics | 1 numeric column | 2 s | Mean, standard deviation, variance, skewness from moments. No min or max. |
| Correlation | 2 columns | 2 s | Association between two markers |
| Group Comparison | 1 column, split by row index | 2 s | Mean of the first half versus the second half. Not a t-test. |
| Linear Regression | 2 columns (predictor, target) | 2 s | Predict one variable from another |
| Mean (legacy) | 1 column | 1 s | Simple aggregate |
| Multi-Group Comparison | 1 value column + optional mask columns | 5 s | Treatment vs control vs placebo |
| Logistic Regression (approx) | Features + binary target | 4 s | Treatment response screening (exploratory only) |
| Pearson Correlation Matrix | 2–6 columns | 8 s | GWAS-style correlation matrix |
| Survival Analysis (approx) | Time + event columns | 3 s | Mean time and events/time. Not a Kaplan-Meier curve. |
| Prevalence and Risk | Outcome + exposure (binary) | 3 s | Epidemiology, risk factors |
| Federated Mean Aggregation | 1 value column, optional weight | 2 s | Meta-analysis across institutions |
| Subgroup Analysis | Value column + binary mask columns | 6 s | Compare a value across subgroups |

## Value range

The encrypted sums hold numbers up to 2^51. The SDK refuses a column whose values would exceed that and asks for a larger unit. Salaries work in thousands, blood pressure as it is. All institutions must use the same unit.

Up to version 0.1.0 the limit was 2^19 and nothing checked it. The skewness and the standard deviation of subgroups and mask groups were then wrong for ordinary data, the latter always 0. Studies with such a key must be created again; the SDK and the server refuse the old keys.

## Several institutions

All statistics are sums, so the server adds the encrypted sums of all datasets of a study. Columns are matched by name. Only comparisons by row position (`group_comparison`, and `multi_group_comparison` without mask columns) need a single dataset.

A computation starts once `threshold_n` institutions have uploaded. This does not prevent every inference: the same question asked before and after one more upload shows the sums of that upload. Do not add data to a study that has results, and do not ask for groups that only one institution fills.
