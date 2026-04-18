import threading
from typing import Dict, Any, List, Optional

from database.database_manager import DatabaseManager


class DatabaseTool:
    """Tool for managing security tickets database"""

    def __init__(self, db_path: str = "security_tickets.db"):
        self.db_manager = DatabaseManager(db_path)
        self._local = threading.local()

    @property
    def current_ticket(self) -> Optional[Dict[str, Any]]:
        """Get current ticket (thread-local)."""
        return getattr(self._local, "current_ticket", None)

    @current_ticket.setter
    def current_ticket(self, value: Optional[Dict[str, Any]]) -> None:
        """Set current ticket (thread-local)."""
        self._local.current_ticket = value
    
    def import_csv_data(self, csv_path: str) -> Dict[str, Any]:
        """Import ticket data from CSV file"""
        try:
            imported_count, errors = self.db_manager.import_csv(csv_path)
            
            return {
                "success": True,
                "imported_count": imported_count,
                "errors": errors,
                "message": f"Successfully imported {imported_count} tickets"
            }
            
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "message": f"Failed to import CSV data: {str(e)}"
            }
    
    def get_highest_priority_ticket(self, filters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Get the highest priority ticket based on filters"""
        try:
            ticket = self.db_manager.get_highest_priority_ticket(filters)
            
            if ticket:
                self.current_ticket = ticket
                return {
                    "success": True,
                    "ticket": ticket,
                    "message": "Found highest priority ticket"
                }
            else:
                return {
                    "success": True,
                    "ticket": None,
                    "message": "No tickets found matching criteria"
                }
                
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "message": f"Failed to get highest priority ticket: {str(e)}"
            }
    
    def get_tickets(self, filters: Optional[Dict[str, Any]] = None, limit: int = 10, offset: int = 0) -> Dict[str, Any]:
        """Get multiple tickets with filters and pagination"""
        try:
            tickets = self.db_manager.get_tickets(filters, limit, offset)
            total_count = self.db_manager.get_ticket_count(filters)
            
            return {
                "success": True,
                "tickets": tickets,
                "total_count": total_count,
                "limit": limit,
                "offset": offset,
                "message": f"Retrieved {len(tickets)} tickets"
            }
            
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "message": f"Failed to get tickets: {str(e)}"
            }
    
    def update_ticket_status(self, case_number: str, status: str) -> Dict[str, Any]:
        """Update ticket status"""
        try:
            success = self.db_manager.update_ticket_status(case_number, status)
            
            if success:
                # Update current ticket if it's the one being modified
                if self.current_ticket and self.current_ticket.get('case_number') == case_number:
                    self.current_ticket['status'] = status
                
                return {
                    "success": True,
                    "message": f"Updated ticket {case_number} status to {status}"
                }
            else:
                return {
                    "success": False,
                    "message": f"Failed to update ticket {case_number} status"
                }
                
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "message": f"Failed to update ticket status: {str(e)}"
            }
    
    def get_ticket_by_case_number(self, case_number: str) -> Dict[str, Any]:
        """Get ticket by case number"""
        try:
            ticket = self.db_manager.get_ticket_by_case_number(case_number)
            
            if ticket:
                self.current_ticket = ticket
                return {
                    "success": True,
                    "ticket": ticket,
                    "message": f"Found ticket {case_number}"
                }
            else:
                return {
                    "success": True,
                    "ticket": None,
                    "message": f"Ticket {case_number} not found"
                }
                
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "message": f"Failed to get ticket: {str(e)}"
            }
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get database statistics"""
        try:
            stats = self.db_manager.get_statistics()
            
            return {
                "success": True,
                "statistics": stats,
                "message": "Retrieved database statistics"
            }
            
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "message": f"Failed to get statistics: {str(e)}"
            }
    
    def get_current_ticket(self) -> Optional[Dict[str, Any]]:
        """Get the currently selected ticket"""
        return self.current_ticket
    
    def reset_current_ticket(self) -> None:
        """Reset the current ticket"""
        self.current_ticket = None
    
    def close(self) -> None:
        """Close database connection"""
        self.db_manager.close()

    def get_analysis_results(self, ticket_case_number: str) -> Dict[str, Any]:
        """Retrieve analysis results for the specified ticket"""
        try:
            results = self.db_manager.get_analysis_results(ticket_case_number)
            
            if results:
                return {
                    "success": True,
                    "results": results,
                    "message": f"Retrieved analysis results for ticket {ticket_case_number}"
                }
            else:
                return {
                    "success": True,
                    "results": None,
                    "message": f"No analysis results found for ticket {ticket_case_number}"
                }
                
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "message": f"Failed to get analysis results: {str(e)}"
            }

    def store_virustotal_results(self, ticket_case_number: str, vt_results: Dict[str, Any]) -> Dict[str, Any]:
        """Store VirusTotal results in database"""
        try:
            success = self.db_manager.store_virustotal_results(ticket_case_number, vt_results)
            
            if success:
                return {
                    "success": True,
                    "message": f"Stored VirusTotal results for ticket {ticket_case_number}"
                }
            else:
                return {
                    "success": False,
                    "message": f"Failed to store VirusTotal results for ticket {ticket_case_number}"
                }
                
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "message": f"Failed to store VirusTotal results: {str(e)}"
            }
    
    def get_virustotal_results(self, ticket_case_number: str) -> Dict[str, Any]:
        """Retrieve VirusTotal results from database"""
        try:
            results = self.db_manager.get_virustotal_results(ticket_case_number)

            if results:
                return {
                    "success": True,
                    "results": results,
                    "message": f"Retrieved VirusTotal results for ticket {ticket_case_number}"
                }
            else:
                return {
                    "success": True,
                    "results": None,
                    "message": f"No VirusTotal results found for ticket {ticket_case_number}"
                }

        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "message": f"Failed to retrieve VirusTotal results: {str(e)}"
            }

    def store_recommendation(self, recommendation_data: Dict[str, Any]) -> Dict[str, Any]:
        """Store a recommendation in the database"""
        try:
            # For SQLite, store in analysis_results as recommendations field
            # For DynamoDB, use dedicated Recommendations table (handled by DynamoDBTool)
            ticket_id = recommendation_data.get("ticket_id")
            if not ticket_id:
                return {
                    "success": False,
                    "error": "ticket_id required",
                    "message": "Failed to store recommendation: ticket_id required"
                }

            # Get existing analysis results and append recommendation
            existing = self.db_manager.get_analysis_results(ticket_id) or {}
            recommendations = existing.get("recommendations", [])
            recommendations.append(recommendation_data)
            existing["recommendations"] = recommendations

            success = self.db_manager.store_analysis_results(ticket_id, existing)

            if success:
                return {
                    "success": True,
                    "recommendation_id": recommendation_data.get("recommendation_id"),
                    "message": f"Stored recommendation for ticket {ticket_id}"
                }
            else:
                return {
                    "success": False,
                    "message": f"Failed to store recommendation for ticket {ticket_id}"
                }

        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "message": f"Failed to store recommendation: {str(e)}"
            }

    def get_recommendations_for_ticket(self, ticket_id: str) -> Dict[str, Any]:
        """Get all recommendations for a ticket"""
        try:
            # For SQLite, get from analysis_results
            analysis = self.db_manager.get_analysis_results(ticket_id) or {}
            recommendations = analysis.get("recommendations", [])

            return {
                "success": True,
                "recommendations": recommendations,
                "count": len(recommendations),
                "message": f"Retrieved {len(recommendations)} recommendations for ticket {ticket_id}"
            }

        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "message": f"Failed to get recommendations: {str(e)}"
            }