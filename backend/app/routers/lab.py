from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..db import get_db
from ..ml import isolation
from ..security import AuthContext, require_admin
from ..services import simulator
from ..services.audit import audit

router = APIRouter(prefix="/api/lab", tags=["detection-lab"])


@router.get("/status")
def status(db: Session = Depends(get_db), _: AuthContext = Depends(require_admin)):
    return {"scenarios": simulator.SCENARIOS, "demo": simulator.demo_counts(db),
            "model_available": isolation.load() is not None,
            "notice": "Events use fictional @example.test accounts and documentation IP "
                      "ranges, are stored with a demo flag and never mix with real sign-ins."}


@router.post("/baseline")
def baseline(db: Session = Depends(get_db), ctx: AuthContext = Depends(require_admin)):
    result = simulator.generate_baseline(db)
    audit(db, ctx.user, "lab.baseline", None, result)
    db.commit()
    return result


@router.post("/scenarios/{scenario_id}")
def run(scenario_id: str, db: Session = Depends(get_db), ctx: AuthContext = Depends(require_admin)):
    try:
        result = simulator.run_scenario(db, scenario_id)
    except KeyError:
        raise HTTPException(404, "Unknown scenario.")
    audit(db, ctx.user, "lab.scenario", scenario_id, {"max_risk": result["max_risk"]})
    db.commit()
    return result


@router.delete("/demo-data")
def clear(db: Session = Depends(get_db), ctx: AuthContext = Depends(require_admin)):
    counts = simulator.clear_demo(db)
    audit(db, ctx.user, "lab.clear", None, counts)
    db.commit()
    return {"deleted": counts}
