"""调查梳理：沿轨迹还原一次调查每一步想查什么、怎么查、查到什么、漏了什么。

``facts`` 只做可核对的计算；``analyst`` 让开发阶段的模型把事实串成说明，
并逐条核对它引用的步骤、记录和原话；``knowledge_advice`` 从调查里找出知识库该补哪类内容。
"""

from .analyst import AnalystContext, ReviewRejected, analyse
from .facts import build_facts
from .knowledge_advice import KnowledgeAdvice, KnowledgeTopic, advise, match_gaps, merge_gap
from .models import Review, TrajectoryFacts
from .records import StoredRecord, load_sqlite_records

__all__ = [
    "AnalystContext", "KnowledgeAdvice", "KnowledgeTopic", "Review", "ReviewRejected", "StoredRecord", "TrajectoryFacts",
    "advise", "analyse", "build_facts", "load_sqlite_records", "match_gaps", "merge_gap",
]
