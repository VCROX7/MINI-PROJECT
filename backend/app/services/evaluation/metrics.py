from typing import List
from app.schemas.evaluation import EvaluationMetrics, ConfusionMatrix


class MetricsCalculator:
    """
    Computes rigorous, mathematically sound binary evaluation metrics with safeguards
    against division-by-zero on edge-case partitions or imbalanced test sets.
    """

    @classmethod
    def calculate_all(cls, y_true: List[int], y_pred: List[int]) -> EvaluationMetrics:
        return cls.calculate(y_true, y_pred)

    @staticmethod
    def calculate(y_true: List[int], y_pred: List[int]) -> EvaluationMetrics:
        if len(y_true) != len(y_pred):
            raise ValueError(f"Length mismatch: y_true ({len(y_true)}) vs y_pred ({len(y_pred)})")

        total = len(y_true)
        if total == 0:
            raise ValueError("Cannot calculate evaluation metrics on empty predictions list.")

        tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
        fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
        tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
        fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)

        precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
        recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
        f1_score = round(2 * (precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0
        fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
        accuracy = round((tp + tn) / total, 4)

        # Assess class distribution and document caveat
        positive_ratio = sum(y_true) / total
        if positive_ratio < 0.25:
            caveat = f"High class imbalance: positive class is only {positive_ratio*100:.1f}% of total samples. Precision and F1 provide more reliable insight than overall accuracy."
        elif positive_ratio > 0.75:
            caveat = f"High class imbalance: positive class accounts for {positive_ratio*100:.1f}% of total samples. Check False Positive Rate closely."
        else:
            caveat = f"Balanced evaluation set: positive class represents {positive_ratio*100:.1f}% of samples."

        return EvaluationMetrics(
            sampleCount=total,
            truePositives=tp,
            falsePositives=fp,
            trueNegatives=tn,
            falseNegatives=fn,
            precision=precision,
            recall=recall,
            f1Score=f1_score,
            falsePositiveRate=fpr,
            accuracy=accuracy,
            classImbalanceCaveat=caveat,
            confusionMatrix=ConfusionMatrix(
                truePositives=tp,
                falsePositives=fp,
                trueNegatives=tn,
                falseNegatives=fn,
            ),
        )


metrics_calculator = MetricsCalculator()
